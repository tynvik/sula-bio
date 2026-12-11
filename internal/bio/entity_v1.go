package bio

import (
	"bytes"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"
)

const (
	// EntityV1Format is the immutable bio.json format identifier (SPEC-1.0 §4.2).
	EntityV1Format = "sula-bio/entity@1"
)

var (
	eid2Pattern          = regexp.MustCompile(`^e2[a-z2-7]{32}$`)
	sshFingerprintRe     = regexp.MustCompile(`^SHA256:[A-Za-z0-9+/=]{32,64}$`)
	gitCommitHexPattern  = regexp.MustCompile(`^(?:[0-9a-f]{40}|[0-9a-f]{64})$`)
	rfc3339UTCPattern    = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?Z$`)
	validEntityKindsV1   = map[string]bool{
		"project": true, "directory": true, "machine": true, "server": true,
		"volume": true, "device": true, "object": true, "person": true,
		"signal-source": true, "custom": true,
	}
)

// IsEID2 reports whether id strictly matches the 34-character Standard 1.0
// self-certifying entity identifier grammar (^e2[a-z2-7]{32}$).
func IsEID2(id string) bool {
	return eid2Pattern.MatchString(id)
}

// IsRFC3339UTC reports whether s is a valid RFC 3339 timestamp with mandatory UTC 'Z' suffix.
func IsRFC3339UTC(s string) bool {
	if !rfc3339UTCPattern.MatchString(s) {
		return false
	}
	_, err := time.Parse(time.RFC3339Nano, s)
	return err == nil
}

// AnchorsV1 captures immutable carrier anchors in genesis.anchors.
type AnchorsV1 struct {
	GitRootCommits []string       `json:"git_root_commits,omitempty"`
	HardwareSerial string         `json:"hardware_serial,omitempty"`
	VolumeUUID     string         `json:"volume_uuid,omitempty"`
	Extra          map[string]any `json:"-"`
}

// Empty reports whether no carrier anchors are populated.
func (a AnchorsV1) Empty() bool {
	return len(a.GitRootCommits) == 0 && a.HardwareSerial == "" && a.VolumeUUID == ""
}

// ForkedFromV1 records lineage when an entity is explicitly forked.
type ForkedFromV1 struct {
	EntityID string         `json:"entity_id"`
	ForkedAt string         `json:"forked_at"`
	Why      string         `json:"why,omitempty"`
	Extra    map[string]any `json:"-"`
}

// InceptionV1 configures initial cryptographic controllers at entity genesis.
type InceptionV1 struct {
	Keys               []string       `json:"keys"`
	NextDigest         string         `json:"next_digest"`
	RequireFIDOForLaws bool           `json:"require_fido_for_laws"`
	Threshold          int            `json:"threshold"`
	Extra              map[string]any `json:"-"`
}

// GenesisV1 is the immutable origin block whose Restricted JCS serialization
// cryptographically derives eid2.
type GenesisV1 struct {
	Anchors      *AnchorsV1     `json:"anchors,omitempty"`
	CreatedAt    string         `json:"created_at"`
	ForkedFrom   *ForkedFromV1  `json:"forked_from,omitempty"`
	Inception    *InceptionV1   `json:"inception,omitempty"`
	InitialName  string         `json:"initial_name"`
	Kind         string         `json:"kind"`
	MigratedFrom string         `json:"migrated_from,omitempty"`
	Nonce        string         `json:"nonce"`
	Extra        map[string]any `json:"-"`
}

// EntityV1 represents the forever-immutable .sula-bio/bio.json document
// (sula-bio/entity@1, SPEC-1.0 §4.2).
type EntityV1 struct {
	Crit       []string       `json:"crit"`
	EntityID   string         `json:"entity_id"`
	Extensions map[string]any `json:"extensions"`
	Format     string         `json:"format"`
	Genesis    GenesisV1      `json:"genesis"`
	Extra      map[string]any `json:"-"`
	RawGenesis map[string]any `json:"-"`
}

// NewEntityV1Options configures creation of a new Standard 1.0 entity.
type NewEntityV1Options struct {
	InitialName  string
	Kind         string
	CreatedAt    string
	Nonce        string // optional override for deterministic tests; if empty, 32B CSPRNG is used
	Anchors      *AnchorsV1
	ForkedFrom   *ForkedFromV1
	Inception    *InceptionV1
	MigratedFrom string
	Extensions   map[string]any
	Extra        map[string]any
	GenesisExtra map[string]any
}

// DeriveEID2 computes eid2 per SPEC-1.0 §4.2:
//
//	eid2 = "e2" || base32_lower_nopad(SHA-256(F("sula-bio/genesis@1", JCS(genesis))))[:32]
func DeriveEID2(genesis map[string]any) (string, error) {
	canon, err := MarshalJCS(genesis, true)
	if err != nil {
		return "", err
	}
	sum := DomainSHA256(DomainGenesis, canon)
	return "e2" + Base32LowerNoPad(sum[:])[:32], nil
}

// NewEntityV1 mints a new Standard 1.0 EntityV1 and returns its exact canonical
// bio.json bytes (JCS(bio) || LF).
func NewEntityV1(opts NewEntityV1Options) (EntityV1, []byte, error) {
	name := NormalizeNFC(strings.TrimSpace(opts.InitialName))
	if !singleLine(name, 128) {
		return EntityV1{}, nil, fail(ErrInvalidRequest, "genesis.initial_name must be a non-empty single-line UTF-8 string <= 128 bytes")
	}
	if !validEntityKindsV1[opts.Kind] {
		return EntityV1{}, nil, fail(ErrInvalidRequest, fmt.Sprintf("invalid entity kind %q", opts.Kind))
	}
	createdAt := opts.CreatedAt
	if createdAt == "" {
		createdAt = time.Now().UTC().Format(time.RFC3339)
	}
	if !IsRFC3339UTC(createdAt) {
		return EntityV1{}, nil, fail(ErrInvalidTime, "genesis.created_at must be RFC 3339 UTC ending in Z")
	}
	nonce := opts.Nonce
	if nonce == "" {
		var err error
		nonce, err = cryptoRandHex(32)
		if err != nil {
			return EntityV1{}, nil, err
		}
	}
	if !hex64.MatchString(nonce) {
		return EntityV1{}, nil, fail(ErrInvalidRequest, "genesis.nonce must be 64 lowercase hex characters")
	}

	gMap := map[string]any{
		"created_at":   createdAt,
		"initial_name": name,
		"kind":         opts.Kind,
		"nonce":        nonce,
	}
	for k, v := range opts.GenesisExtra {
		if _, exists := gMap[k]; !exists {
			gMap[k] = v
		}
	}
	if opts.Anchors != nil {
		am, err := anchorsToMap(*opts.Anchors)
		if err != nil {
			return EntityV1{}, nil, err
		}
		gMap["anchors"] = am
	}
	if opts.ForkedFrom != nil {
		fm, err := forkedFromToMap(*opts.ForkedFrom)
		if err != nil {
			return EntityV1{}, nil, err
		}
		gMap["forked_from"] = fm
	}
	if opts.Inception != nil {
		im, err := inceptionToMap(*opts.Inception)
		if err != nil {
			return EntityV1{}, nil, err
		}
		gMap["inception"] = im
	}
	if opts.MigratedFrom != "" {
		if !IsReverseDNSKey(opts.MigratedFrom) {
			return EntityV1{}, nil, fail(ErrInvalidRequest, "genesis.migrated_from must match <reverse-dns>:<key>")
		}
		gMap["migrated_from"] = opts.MigratedFrom
	}

	eid2, err := DeriveEID2(gMap)
	if err != nil {
		return EntityV1{}, nil, err
	}

	ext := opts.Extensions
	if ext == nil {
		ext = map[string]any{}
	}
	bioMap := map[string]any{
		"crit":       []any{},
		"entity_id":  eid2,
		"extensions": ext,
		"format":     EntityV1Format,
		"genesis":    gMap,
	}
	for k, v := range opts.Extra {
		if _, exists := bioMap[k]; !exists {
			bioMap[k] = v
		}
	}

	canon, err := MarshalJCS(bioMap, true)
	if err != nil {
		return EntityV1{}, nil, err
	}
	raw := append(canon, '\n')
	parsed, err := ParseEntityV1(raw)
	if err != nil {
		return EntityV1{}, nil, err
	}
	return parsed, raw, nil
}

// ParseEntityV1 strictly parses and verifies a Standard 1.0 .sula-bio/bio.json
// per SPEC-1.0 §4.2 & §4.3:
//  1. Enforces byte-exact immutability: raw == JCS(bio) + "\n"
//  2. Enforces Restricted JCS (no floats, no duplicate keys, ASCII envelope keys, no BOM)
//  3. Rejects any unrecognized extension in crit (E_UNSUPPORTED_CRIT)
//  4. Verifies entity_id == DeriveEID2(genesis) (E_ENTITY_IDENTITY_INVALID)
//  5. Preserves all unknown fields verbatim in Extra / Genesis.Extra.
func ParseEntityV1(raw []byte) (EntityV1, error) {
	if len(raw) == 0 || raw[len(raw)-1] != '\n' {
		return EntityV1{}, fail(ErrEntityIdentityInvalid, "bio.json must end with a single LF byte")
	}
	body := raw[:len(raw)-1]
	if bytes.ContainsAny(body, "\r\n") {
		return EntityV1{}, fail(ErrEntityIdentityInvalid, "bio.json must be single-line canonical JCS + LF")
	}
	val, err := ParseStrictJCS(body, true)
	if err != nil {
		return EntityV1{}, err
	}
	obj, ok := val.(map[string]any)
	if !ok {
		return EntityV1{}, fail(ErrEntityIdentityInvalid, "bio.json root must be a JSON object")
	}
	canon, err := MarshalJCS(obj, true)
	if err != nil {
		return EntityV1{}, err
	}
	if !bytes.Equal(body, canon) {
		return EntityV1{}, fail(ErrEntityIdentityInvalid, "bio.json raw bytes do not match Restricted JCS canonical form")
	}

	format, ok := obj["format"].(string)
	if !ok || format != EntityV1Format {
		return EntityV1{}, fail(ErrEntityIdentityInvalid, fmt.Sprintf("expected bio.json format %q", EntityV1Format))
	}

	crit, err := parseCritList(obj["crit"])
	if err != nil {
		return EntityV1{}, err
	}
	if len(crit) > 0 {
		return EntityV1{}, detail(ErrUnsupportedCrit, fmt.Sprintf("unsupported critical extension %q", crit[0]), "crit", crit)
	}

	extensions, ok := obj["extensions"].(map[string]any)
	if !ok {
		return EntityV1{}, fail(ErrEntityIdentityInvalid, "bio.json requires extensions object")
	}

	eid, ok := obj["entity_id"].(string)
	if !ok || !IsEID2(eid) {
		return EntityV1{}, fail(ErrEntityIdentityInvalid, "bio.json entity_id must match eid2 grammar ^e2[a-z2-7]{32}$")
	}

	gObj, ok := obj["genesis"].(map[string]any)
	if !ok {
		return EntityV1{}, fail(ErrEntityIdentityInvalid, "bio.json requires genesis object")
	}
	gen, err := parseGenesisV1(gObj)
	if err != nil {
		return EntityV1{}, err
	}

	derived, err := DeriveEID2(gObj)
	if err != nil {
		return EntityV1{}, err
	}
	if eid != derived {
		return EntityV1{}, fail(ErrEntityIdentityInvalid, fmt.Sprintf("entity_id %q does not match derived eid2 %q", eid, derived))
	}

	extra := map[string]any{}
	for k, v := range obj {
		switch k {
		case "crit", "entity_id", "extensions", "format", "genesis":
		default:
			extra[k] = v
		}
	}
	if len(extra) == 0 {
		extra = nil
	}

	return EntityV1{
		Crit:       crit,
		EntityID:   eid,
		Extensions: extensions,
		Format:     format,
		Genesis:    gen,
		Extra:      extra,
		RawGenesis: gObj,
	}, nil
}

func parseCritList(raw any) ([]string, error) {
	arr, ok := raw.([]any)
	if !ok {
		return nil, fail(ErrEntityIdentityInvalid, "crit must be an array of ASCII strings")
	}
	out := make([]string, 0, len(arr))
	for _, item := range arr {
		s, ok := item.(string)
		if !ok || s == "" || !isPrintableASCII(s) {
			return nil, fail(ErrEntityIdentityInvalid, "crit entries must be non-empty printable ASCII strings")
		}
		out = append(out, s)
	}
	if !sortedUnique(out) {
		return nil, fail(ErrEntityIdentityInvalid, "crit must be strictly sorted and unique")
	}
	return out, nil
}

func parseGenesisV1(g map[string]any) (GenesisV1, error) {
	createdAt, ok := g["created_at"].(string)
	if !ok || !IsRFC3339UTC(createdAt) {
		return GenesisV1{}, fail(ErrInvalidTime, "genesis.created_at must be RFC 3339 UTC ending in Z")
	}
	name, ok := g["initial_name"].(string)
	if !ok || !singleLine(name, 128) {
		return GenesisV1{}, fail(ErrEntityIdentityInvalid, "genesis.initial_name must be non-empty single-line UTF-8 <= 128 bytes")
	}
	kind, ok := g["kind"].(string)
	if !ok || !validEntityKindsV1[kind] {
		return GenesisV1{}, fail(ErrEntityIdentityInvalid, fmt.Sprintf("invalid genesis.kind %q", kind))
	}
	nonce, ok := g["nonce"].(string)
	if !ok || !hex64.MatchString(nonce) {
		return GenesisV1{}, fail(ErrEntityIdentityInvalid, "genesis.nonce must be 64 lowercase hex characters")
	}

	res := GenesisV1{
		CreatedAt:   createdAt,
		InitialName: name,
		Kind:        kind,
		Nonce:       nonce,
	}

	if rawAnchors, has := g["anchors"]; has {
		am, ok := rawAnchors.(map[string]any)
		if !ok {
			return GenesisV1{}, fail(ErrEntityIdentityInvalid, "genesis.anchors must be an object")
		}
		a, err := parseAnchorsV1(am)
		if err != nil {
			return GenesisV1{}, err
		}
		res.Anchors = &a
	}
	if rawFork, has := g["forked_from"]; has {
		fm, ok := rawFork.(map[string]any)
		if !ok {
			return GenesisV1{}, fail(ErrEntityIdentityInvalid, "genesis.forked_from must be an object")
		}
		f, err := parseForkedFromV1(fm)
		if err != nil {
			return GenesisV1{}, err
		}
		res.ForkedFrom = &f
	}
	if rawInc, has := g["inception"]; has {
		im, ok := rawInc.(map[string]any)
		if !ok {
			return GenesisV1{}, fail(ErrEntityIdentityInvalid, "genesis.inception must be an object")
		}
		inc, err := parseInceptionV1(im)
		if err != nil {
			return GenesisV1{}, err
		}
		res.Inception = &inc
	}
	if rawMig, has := g["migrated_from"]; has {
		mf, ok := rawMig.(string)
		if !ok || !IsReverseDNSKey(mf) {
			return GenesisV1{}, fail(ErrEntityIdentityInvalid, "genesis.migrated_from must match <reverse-dns>:<key>")
		}
		res.MigratedFrom = mf
	}

	extra := map[string]any{}
	for k, v := range g {
		switch k {
		case "anchors", "created_at", "forked_from", "inception", "initial_name", "kind", "migrated_from", "nonce":
		default:
			extra[k] = v
		}
	}
	if len(extra) > 0 {
		res.Extra = extra
	}
	return res, nil
}

func parseAnchorsV1(m map[string]any) (AnchorsV1, error) {
	var a AnchorsV1
	if rawCommits, has := m["git_root_commits"]; has {
		arr, ok := rawCommits.([]any)
		if !ok {
			return a, fail(ErrEntityIdentityInvalid, "genesis.anchors.git_root_commits must be an array")
		}
		for _, item := range arr {
			s, ok := item.(string)
			if !ok || !gitCommitHexPattern.MatchString(s) {
				return a, fail(ErrEntityIdentityInvalid, "invalid git_root_commits hex OID")
			}
			a.GitRootCommits = append(a.GitRootCommits, s)
		}
	}
	if rawSerial, has := m["hardware_serial"]; has {
		s, ok := rawSerial.(string)
		if !ok || !singleLine(s, 128) {
			return a, fail(ErrEntityIdentityInvalid, "invalid hardware_serial")
		}
		a.HardwareSerial = s
	}
	if rawVol, has := m["volume_uuid"]; has {
		s, ok := rawVol.(string)
		if !ok || !singleLine(s, 128) {
			return a, fail(ErrEntityIdentityInvalid, "invalid volume_uuid")
		}
		a.VolumeUUID = s
	}
	extra := map[string]any{}
	for k, v := range m {
		switch k {
		case "git_root_commits", "hardware_serial", "volume_uuid":
		default:
			extra[k] = v
		}
	}
	if len(extra) > 0 {
		a.Extra = extra
	}
	return a, nil
}

func parseForkedFromV1(m map[string]any) (ForkedFromV1, error) {
	var f ForkedFromV1
	eid, ok := m["entity_id"].(string)
	if !ok || !IsEID2(eid) {
		return f, fail(ErrEntityIdentityInvalid, "genesis.forked_from.entity_id must be valid eid2")
	}
	at, ok := m["forked_at"].(string)
	if !ok || !IsRFC3339UTC(at) {
		return f, fail(ErrInvalidTime, "genesis.forked_from.forked_at must be RFC 3339 UTC")
	}
	f.EntityID = eid
	f.ForkedAt = at
	if rawWhy, has := m["why"]; has {
		w, ok := rawWhy.(string)
		if !ok || !singleLine(w, 512) {
			return f, fail(ErrEntityIdentityInvalid, "genesis.forked_from.why must be a single line <= 512 bytes")
		}
		f.Why = w
	}
	extra := map[string]any{}
	for k, v := range m {
		switch k {
		case "entity_id", "forked_at", "why":
		default:
			extra[k] = v
		}
	}
	if len(extra) > 0 {
		f.Extra = extra
	}
	return f, nil
}

func parseInceptionV1(m map[string]any) (InceptionV1, error) {
	var inc InceptionV1
	rawKeys, ok := m["keys"].([]any)
	if !ok || len(rawKeys) == 0 {
		return inc, fail(ErrEntityIdentityInvalid, "genesis.inception.keys must be a non-empty array")
	}
	seenKeys := make(map[string]bool, len(rawKeys))
	for _, item := range rawKeys {
		k, ok := item.(string)
		if !ok || !sshFingerprintRe.MatchString(k) {
			return inc, fail(ErrEntityIdentityInvalid, "genesis.inception.keys must contain SHA256:<fingerprint> strings")
		}
		if seenKeys[k] {
			return inc, fail(ErrEntityIdentityInvalid, fmt.Sprintf("duplicate key fingerprint %q in genesis.inception.keys", k))
		}
		seenKeys[k] = true
		inc.Keys = append(inc.Keys, k)
	}
	nd, ok := m["next_digest"].(string)
	if !ok || !IsSHA256Digest(nd) {
		return inc, fail(ErrEntityIdentityInvalid, "genesis.inception.next_digest must be a sha256:<64hex> digest")
	}
	inc.NextDigest = nd
	if rawFido, has := m["require_fido_for_laws"]; has {
		b, ok := rawFido.(bool)
		if !ok {
			return inc, fail(ErrEntityIdentityInvalid, "genesis.inception.require_fido_for_laws must be boolean")
		}
		inc.RequireFIDOForLaws = b
	}
	thr, ok := m["threshold"].(int64)
	if !ok || thr < 1 || int(thr) > len(inc.Keys) {
		return inc, fail(ErrEntityIdentityInvalid, "genesis.inception.threshold must be in [1, len(keys)]")
	}
	inc.Threshold = int(thr)
	extra := map[string]any{}
	for k, v := range m {
		switch k {
		case "keys", "next_digest", "require_fido_for_laws", "threshold":
		default:
			extra[k] = v
		}
	}
	if len(extra) > 0 {
		inc.Extra = extra
	}
	return inc, nil
}

func anchorsToMap(a AnchorsV1) (map[string]any, error) {
	m := map[string]any{}
	for k, v := range a.Extra {
		m[k] = v
	}
	if len(a.GitRootCommits) > 0 {
		arr := make([]any, len(a.GitRootCommits))
		for i, c := range a.GitRootCommits {
			arr[i] = c
		}
		m["git_root_commits"] = arr
	}
	if a.HardwareSerial != "" {
		m["hardware_serial"] = a.HardwareSerial
	}
	if a.VolumeUUID != "" {
		m["volume_uuid"] = a.VolumeUUID
	}
	return m, nil
}

func forkedFromToMap(f ForkedFromV1) (map[string]any, error) {
	if !IsEID2(f.EntityID) {
		return nil, fail(ErrInvalidRequest, "forked_from.entity_id must be valid eid2")
	}
	if !IsRFC3339UTC(f.ForkedAt) {
		return nil, fail(ErrInvalidTime, "forked_from.forked_at must be RFC 3339 UTC")
	}
	m := map[string]any{
		"entity_id": f.EntityID,
		"forked_at": f.ForkedAt,
	}
	if f.Why != "" {
		m["why"] = f.Why
	}
	for k, v := range f.Extra {
		if _, exists := m[k]; !exists {
			m[k] = v
		}
	}
	return m, nil
}

func inceptionToMap(inc InceptionV1) (map[string]any, error) {
	if len(inc.Keys) == 0 || inc.Threshold < 1 || inc.Threshold > len(inc.Keys) {
		return nil, fail(ErrInvalidRequest, "inception requires non-empty keys and valid threshold")
	}
	if !IsSHA256Digest(inc.NextDigest) {
		return nil, fail(ErrInvalidRequest, "inception.next_digest must be sha256:<64hex>")
	}
	arr := make([]any, len(inc.Keys))
	seenKeys := make(map[string]bool, len(inc.Keys))
	for i, k := range inc.Keys {
		if !sshFingerprintRe.MatchString(k) {
			return nil, fail(ErrInvalidRequest, "inception.keys must contain SHA256:<fingerprint> strings")
		}
		if seenKeys[k] {
			return nil, fail(ErrInvalidRequest, fmt.Sprintf("duplicate key fingerprint %q in inception.keys", k))
		}
		seenKeys[k] = true
		arr[i] = k
	}
	m := map[string]any{
		"keys":                  arr,
		"next_digest":           inc.NextDigest,
		"require_fido_for_laws": inc.RequireFIDOForLaws,
		"threshold":             int64(inc.Threshold),
	}
	for k, v := range inc.Extra {
		if _, exists := m[k]; !exists {
			m[k] = v
		}
	}
	return m, nil
}

// CheckCarrierAnchors detects copy-inheritance (SPEC-1.0 §4.2):
// When genesis.anchors declares carrier anchors AND live carrier observation
// reports a non-empty anchor set that is completely disjoint from genesis.anchors,
// it returns E_IDENTITY_COPIED.
func CheckCarrierAnchors(genesisAnchors, liveAnchors AnchorsV1) error {
	if genesisAnchors.Empty() || liveAnchors.Empty() {
		return nil
	}
	matched := false
	compared := false

	if len(genesisAnchors.GitRootCommits) > 0 && len(liveAnchors.GitRootCommits) > 0 {
		compared = true
		for _, liveCommit := range liveAnchors.GitRootCommits {
			if slices.Contains(genesisAnchors.GitRootCommits, liveCommit) {
				matched = true
				break
			}
		}
	}
	if genesisAnchors.VolumeUUID != "" && liveAnchors.VolumeUUID != "" {
		compared = true
		if genesisAnchors.VolumeUUID == liveAnchors.VolumeUUID {
			matched = true
		}
	}
	if genesisAnchors.HardwareSerial != "" && liveAnchors.HardwareSerial != "" {
		compared = true
		if genesisAnchors.HardwareSerial == liveAnchors.HardwareSerial {
			matched = true
		}
	}
	if compared && !matched {
		return fail(ErrIdentityCopied, "live carrier anchors are disjoint from genesis.anchors; mint a forked identity or confirm carrier relocation")
	}
	return nil
}
