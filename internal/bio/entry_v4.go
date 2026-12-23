package bio

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"path"
	"slices"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	// EntryV4Format is the Standard 1.0 knowledge entry format identifier (SPEC-1.0 §5.2).
	EntryV4Format = "sula-bio/entry@4"

	// EntryFormat aliases EntryV4Format for callers referencing the active entry format.
	EntryFormat = EntryV4Format

	maxEntryBytes = 4 << 20

	// ErasedBodyPlaceholder is the exact canonical body of a purged entry@4 record.
	ErasedBodyPlaceholder = "[ERASED]\n"
)

var nonEnvelopeFrontmatterKeys = map[string]bool{
	"content_meta": true,
	"erased":       true,
	"salt":         true,
	"seal":         true,
	"sig":          true,
}

// EventTime represents the Standard 1.0 event_time object ({basis, value[, end]})
// while retaining helper compatibility fields for CLI/MCP callers.
type EventTime struct {
	Time      string `json:"value,omitempty"`
	End       string `json:"end,omitempty"`
	Precision string `json:"precision,omitempty"`
	Basis     string `json:"basis,omitempty"`
}

// LineageV4 holds portable, non-PII authoring lineage (never OS usernames).
type LineageV4 struct {
	Role    string `json:"role,omitempty"`
	Model   string `json:"model,omitempty"`
	Harness string `json:"harness,omitempty"`
}

// EntryV4 represents a parsed Standard 1.0 knowledge record (sula-bio/entry@4)
// with lossless preservation of unknown envelope and content_meta fields.
type EntryV4 struct {
	Format            string         `json:"format,omitempty"`
	ID                string         `json:"id"`
	HK                string         `json:"-"`
	EntityID          string         `json:"entity_id"`
	KeyNS             string         `json:"key_ns,omitempty"`
	Kind              string         `json:"kind"`
	TemporalLaw       string         `json:"temporal_law"`
	Topic             string         `json:"topic,omitempty"`
	Title             string         `json:"title,omitempty"`
	Body              string         `json:"-"`
	Tags              []string       `json:"tags,omitempty"`
	Concepts          []string       `json:"concepts,omitempty"`
	Anchors           []string       `json:"anchors,omitempty"`
	Quotes            []string       `json:"quotes,omitempty"`
	EventTime         EventTime      `json:"event_time,omitempty"`
	RecordedAt        string         `json:"recorded_at"`
	SourceType        string         `json:"source_type,omitempty"`
	Provenance        string         `json:"provenance,omitempty"`
	Confidence        string         `json:"confidence,omitempty"`
	SubjectKey        string         `json:"subject_key,omitempty"`
	KeyBy             string         `json:"key_by,omitempty"`
	KeyGiven          string         `json:"key_given,omitempty"`
	ValidFrom         string         `json:"valid_from,omitempty"`
	Shape             []string       `json:"shape,omitempty"`
	Quote             string         `json:"quote,omitempty"`
	AmendTarget       string         `json:"target,omitempty"`
	AmendKey          string         `json:"key,omitempty"`
	AmendAlias        []string       `json:"alias,omitempty"`
	AmendFold         string         `json:"fold,omitempty"`
	AmendVerdict      string         `json:"verdict,omitempty"`
	AmendAt           string         `json:"at,omitempty"`
	Supersedes        string         `json:"supersedes,omitempty"`
	AdditionalParents []string       `json:"additional_parents,omitempty"`
	ConflictsWith     []string       `json:"conflicts_with,omitempty"`
	Annotates         string         `json:"annotates,omitempty"`
	Resolves          []string       `json:"resolves,omitempty"`
	EvidenceRefs      []string       `json:"evidence_refs,omitempty"`
	PromotedFrom      string         `json:"promoted_from,omitempty"`
	ImportedFrom      string         `json:"imported_from,omitempty"`
	ReviewAt          string         `json:"review_at,omitempty"`
	Scope             string         `json:"scope,omitempty"`
	Lineage           *LineageV4     `json:"lineage,omitempty"`
	Normalized        []string       `json:"normalized,omitempty"`
	Signer            string         `json:"signer,omitempty"`
	Crit              []string       `json:"crit,omitempty"`
	Extensions        map[string]any `json:"extensions,omitempty"`

	// Cryptographic commitments and storage metadata.
	ContentDigest string `json:"content,omitempty"`
	ContentHex    string `json:"-"`
	OpDigest      string `json:"op_digest,omitempty"`
	Seal          string `json:"seal,omitempty"`
	Salt          string `json:"salt,omitempty"`
	SaltBytes     []byte `json:"-"`
	Sig           string `json:"sig,omitempty"`
	Erased        bool   `json:"erased,omitempty"`

	// Lossless raw maps & canonical forms for Reader Tolerance Law & folding.
	Envelope      map[string]any `json:"-"`
	ContentMeta   map[string]any `json:"-"`
	EOpJCS        string         `json:"-"`
	ContentJCS    string         `json:"-"`
	RelPath       string         `json:"-"`
	InvisibleTags []string       `json:"-"`

	// Convenience compatibility projections populated from Lineage/Envelope.
	ActorRole string `json:"actor_role,omitempty"`
	Model     string `json:"model,omitempty"`
	Harness   string `json:"harness,omitempty"`
	Actor     string `json:"actor,omitempty"`
}

// EntryV3 is an alias kept only for narrow internal compilation continuity during
// WP3; all on-disk and wire formats are strictly sula-bio/entry@4.
type EntryV3 = EntryV4

// EffectiveTemporalLaw returns the mandatory Standard 1.0 temporal law ("state" or "grain").
func (e EntryV4) EffectiveTemporalLaw() string {
	if e.TemporalLaw != "" {
		return e.TemporalLaw
	}
	if IsGrainKind(e.Kind) {
		return "grain"
	}
	return "state"
}

// LineageTag formats a concise badge from portable lineage fields.
func (e EntryV4) LineageTag() string {
	role, model, harness := e.ActorRole, e.Model, e.Harness
	if e.Lineage != nil {
		if role == "" {
			role = e.Lineage.Role
		}
		if model == "" {
			model = e.Lineage.Model
		}
		if harness == "" {
			harness = e.Lineage.Harness
		}
	}
	return FormatLineage(role, model, harness, "")
}

// Parents returns the union {supersedes} U additional_parents U resolves.
func (e EntryV4) Parents() []string {
	out := make([]string, 0, 1+len(e.AdditionalParents)+len(e.Resolves))
	if e.Supersedes != "" {
		out = append(out, e.Supersedes)
	}
	out = append(out, e.AdditionalParents...)
	out = append(out, e.Resolves...)
	return out
}

func (e EntryV4) parents() []string { return e.Parents() }

// RecordSHA256 returns the entry's seal digest (without "sha256:" prefix) for
// callers expecting a 64-hex content hash.
func (e EntryV4) SealHex() string {
	return strings.TrimPrefix(e.Seal, "sha256:")
}

// EntryKeyHashV4 computes Equation (1):
//
//	hk = hex(SHA-256(F("sula-bio/idem-key@4", UTF8(eid), UTF8(ns), UTF8(K))))
func EntryKeyHashV4(eid, ns, key string) string {
	return DomainSHA256Hex(DomainIdemKey, []byte(eid), []byte(ns), []byte(key))
}

// EntryIDV4 returns the logical entry ID "k-" || hk.
func EntryIDV4(eid, ns, key string) string {
	return "k-" + EntryKeyHashV4(eid, ns, key)
}

// EntryRelPathV4 returns the canonical forward-slash shard path:
// entries/<hk[0:2]>/k-<hk>.<c[0:12]>.md
func EntryRelPathV4(hk, cHex string) string {
	cHex = strings.TrimPrefix(cHex, "sha256:")
	return path.Join("entries", hk[:2], "k-"+hk+"."+cHex[:12]+".md")
}

// EntryContentDigestV4 computes Equation (3):
//
//	c = hex(SHA-256(F("sula-bio/content@4", salt16, JCS(C))))
func EntryContentDigestV4(salt16 []byte, contentObj map[string]any) (cHex string, cDigest string, cJCS []byte, err error) {
	if len(salt16) != 16 {
		return "", "", nil, fail(ErrCorruptEntry, "entry@4 salt must be 16 bytes")
	}
	cJCS, err = MarshalJCS(contentObj, false)
	if err != nil {
		return "", "", nil, err
	}
	cHex = DomainSHA256Hex(DomainContent, salt16, cJCS)
	return cHex, "sha256:" + cHex, cJCS, nil
}

// EntryOpDigestV4 computes Equation (4):
//
//	od = hex(SHA-256(F("sula-bio/op@4", UTF8(hk), JCS(E_op), UTF8("sha256:" || c))))
func EntryOpDigestV4(hk string, eOp map[string]any, contentDigest string) (odHex string, odDigest string, eOpJCS []byte, err error) {
	if !hex64.MatchString(hk) || !IsSHA256Digest(contentDigest) {
		return "", "", nil, fail(ErrCorruptEntry, "invalid hk or content digest")
	}
	eOpJCS, err = MarshalJCS(eOp, true)
	if err != nil {
		return "", "", nil, err
	}
	odHex = DomainSHA256Hex(DomainOp, []byte(hk), eOpJCS, []byte(contentDigest))
	return odHex, "sha256:" + odHex, eOpJCS, nil
}

// EntrySealV4 computes Equations (5) and (6):
//
//	env  = JCS(E_full)
//	seal = hex(SHA-256(F("sula-bio/entry@4", env)))
func EntrySealV4(envFull map[string]any) (sealHex string, sealDigest string, envJCS []byte, err error) {
	envJCS, err = MarshalJCS(envFull, true)
	if err != nil {
		return "", "", nil, err
	}
	sealHex = DomainSHA256Hex(DomainEntry, envJCS)
	return sealHex, "sha256:" + sealHex, envJCS, nil
}

func extractEOp(envFull map[string]any) map[string]any {
	eOp := make(map[string]any, len(envFull))
	for k, v := range envFull {
		switch k {
		case "content", "op_digest", "recorded_at", "signer":
			continue
		default:
			eOp[k] = v
		}
	}
	return eOp
}

// VerifyEntryV4Options configures entry@4 parsing and cryptographic verification.
type VerifyEntryV4Options struct {
	ExpectedEID  string
	Tombstones   []ErasureV1 // non-nil enforces tombstone presence for erased entries
	Controllers  map[string]bool
	PubKeys      map[string]string
	Revoked      map[string]RevokedKeyRecord
	Endorsements map[string]EndorsementRecord
}

// ParseEntryV4 parses and cryptographically verifies a Standard 1.0 entry@4
// bijective Markdown document per SPEC-1.0 §5.1–§5.2 and Reader Tolerance Law §4.3.
func ParseEntryV4(raw []byte, opts VerifyEntryV4Options) (EntryV4, error) {
	if len(raw) > maxEntryBytes {
		return EntryV4{}, fail(ErrBudget, "entry exceeds 4 MiB limit")
	}
	if !utf8.Valid(raw) {
		return EntryV4{}, fail(ErrCorruptEntry, "entry is not valid UTF-8")
	}
	text := string(raw)
	if !strings.HasPrefix(text, "---\n") {
		return EntryV4{}, fail(ErrCorruptEntry, "entry missing leading frontmatter delimiter")
	}
	rest := text[4:]
	hdr, bodyRaw, ok := strings.Cut(rest, "\n---\n\n")
	if !ok {
		return EntryV4{}, fail(ErrCorruptEntry, "entry missing closing frontmatter delimiter")
	}
	body := normalizeBody(bodyRaw)

	fm := make(map[string]any)
	prevKey := ""
	hasPrev := false
	for line := range strings.SplitSeq(hdr, "\n") {
		k, vr, hasColon := strings.Cut(line, ": ")
		if !hasColon || k == "" || strings.ContainsAny(k, " \t") {
			return EntryV4{}, fail(ErrCorruptEntry, "malformed frontmatter line")
		}
		if !isPrintableASCII(k) {
			return EntryV4{}, fail(ErrCanonNonCanonical, fmt.Sprintf("non-ASCII frontmatter key %q", k))
		}
		if _, dup := fm[k]; dup {
			return EntryV4{}, fail(ErrCanonDuplicateKey, fmt.Sprintf("duplicate frontmatter key %q", k))
		}
		if hasPrev && k <= prevKey {
			return EntryV4{}, fail(ErrCorruptEntry, fmt.Sprintf("unsorted frontmatter key %q after %q", k, prevKey))
		}
		prevKey = k
		hasPrev = true

		envMode := k != "content_meta"
		val, err := ParseStrictJCS([]byte(vr), envMode)
		if err != nil {
			return EntryV4{}, err
		}
		fm[k] = val
	}

	// Legacy unsalted body sha256 is strictly forbidden in entry@4.
	if _, hasLegacySHA := fm["sha256"]; hasLegacySHA {
		return EntryV4{}, fail(ErrCorruptEntry, "unsalted sha256 frontmatter key is forbidden in entry@4")
	}

	env := make(map[string]any, len(fm))
	for k, v := range fm {
		if !nonEnvelopeFrontmatterKeys[k] {
			env[k] = v
		}
	}

	formatStr, _ := env["format"].(string)
	if formatStr != EntryV4Format {
		return EntryV4{}, fail(ErrCorruptEntry, fmt.Sprintf("expected format %q, got %q", EntryV4Format, formatStr))
	}
	tLaw, _ := env["temporal_law"].(string)
	if tLaw != "state" && tLaw != "grain" {
		return EntryV4{}, fail(ErrCorruptEntry, fmt.Sprintf("invalid temporal_law %q", tLaw))
	}
	eid, _ := env["entity_id"].(string)
	if !IsEID2(eid) {
		return EntryV4{}, fail(ErrCorruptEntry, "invalid entity_id in entry@4")
	}
	if opts.ExpectedEID != "" && eid != opts.ExpectedEID {
		return EntryV4{}, fail(ErrCorruptEntry, fmt.Sprintf("entry entity_id %q does not match expected %q", eid, opts.ExpectedEID))
	}

	// Enforce crit extension check (Reader Tolerance Law §4.3).
	var crit []string
	if rawCrit, hasCrit := env["crit"]; hasCrit {
		arr, ok := rawCrit.([]any)
		if !ok {
			return EntryV4{}, fail(ErrCorruptEntry, "crit must be an array")
		}
		for _, item := range arr {
			s, ok := item.(string)
			if !ok {
				return EntryV4{}, fail(ErrCorruptEntry, "crit elements must be strings")
			}
			crit = append(crit, s)
		}
		if len(crit) > 0 {
			return EntryV4{}, detail(ErrUnsupportedCrit, fmt.Sprintf("unsupported critical extension %q", crit[0]), "crit", crit)
		}
	} else {
		crit = []string{}
	}

	lid, _ := env["id"].(string)
	hk, hasK := strings.CutPrefix(lid, "k-")
	if !hasK || !hex64.MatchString(hk) {
		return EntryV4{}, fail(ErrCorruptEntry, "entry id must match k-<64hex>")
	}
	cd, _ := env["content"].(string)
	od, _ := env["op_digest"].(string)
	seal, _ := fm["seal"].(string)
	if !IsSHA256Digest(cd) || !IsSHA256Digest(od) || !IsSHA256Digest(seal) {
		return EntryV4{}, fail(ErrCorruptEntry, "content, op_digest, and seal must be sha256:<64hex>")
	}

	// Verify equations (5)-(6): seal over JCS(E_full).
	_, wantSeal, _, err := EntrySealV4(env)
	if err != nil {
		return EntryV4{}, err
	}
	if seal != wantSeal {
		return EntryV4{}, fail(ErrCorruptEntry, "entry seal verification failed")
	}

	// Verify equation (4): op_digest over (hk, JCS(E_op), content).
	eOp := extractEOp(env)
	_, wantOD, eOpJCS, err := EntryOpDigestV4(hk, eOp, cd)
	if err != nil {
		return EntryV4{}, err
	}
	if od != wantOD {
		return EntryV4{}, fail(ErrCorruptEntry, "entry op_digest verification failed")
	}

	erasedVal, hasErased := fm["erased"]
	erased := false
	if hasErased {
		b, ok := erasedVal.(bool)
		if !ok {
			return EntryV4{}, fail(ErrCorruptEntry, "erased must be boolean")
		}
		erased = b
	}

	var saltHex string
	var saltBytes []byte
	var cm map[string]any
	var contentJCS string
	if erased {
		if _, hasSalt := fm["salt"]; hasSalt {
			return EntryV4{}, fail(ErrCorruptEntry, "erased entry must not retain salt")
		}
		if _, hasCM := fm["content_meta"]; hasCM {
			return EntryV4{}, fail(ErrCorruptEntry, "erased entry must not retain content_meta")
		}
		if body != ErasedBodyPlaceholder {
			return EntryV4{}, fail(ErrCorruptEntry, "erased entry body must be [ERASED]")
		}
		if opts.Tombstones != nil {
			if err := VerifyIDHasValidTombstoneForEntity(lid, eid, opts.Tombstones, opts.Controllers); err != nil {
				return EntryV4{}, err
			}
		}
	} else {
		var ok bool
		saltHex, ok = fm["salt"].(string)
		if !ok || !hex32.MatchString(saltHex) {
			return EntryV4{}, fail(ErrCorruptEntry, "entry salt must be 32 lowercase hex chars")
		}
		saltBytes, err = hex.DecodeString(saltHex)
		if err != nil || len(saltBytes) != 16 {
			return EntryV4{}, fail(ErrCorruptEntry, "invalid entry salt hex")
		}
		cm, ok = fm["content_meta"].(map[string]any)
		if !ok {
			return EntryV4{}, fail(ErrCorruptEntry, "entry requires content_meta object")
		}
		if _, hasBody := cm["body"]; hasBody {
			return EntryV4{}, fail(ErrCorruptEntry, "content_meta must not contain body key")
		}
		titleStr, _ := cm["title"].(string)
		if titleStr == "" {
			return EntryV4{}, fail(ErrCorruptEntry, "content_meta requires non-empty title")
		}
		cObj := make(map[string]any, len(cm)+1)
		for k, v := range cm {
			cObj[k] = v
		}
		cObj["body"] = body
		_, wantCD, cJCSBytes, err := EntryContentDigestV4(saltBytes, cObj)
		if err != nil {
			return EntryV4{}, err
		}
		if cd != wantCD {
			return EntryV4{}, fail(ErrCorruptEntry, "entry salted content commitment mismatch")
		}
		contentJCS = string(cJCSBytes)
	}

	sigStr, _ := fm["sig"].(string)
	signerStr, _ := env["signer"].(string)
	provStr := stringField(env, "provenance")
	if strings.HasSuffix(provStr, "✓") && (sigStr == "" || signerStr == "") {
		return EntryV4{}, fail(ErrBadSignature, "signed provenance ✓ requires non-empty sig and signer")
	}
	if sigStr != "" && signerStr == "" {
		return EntryV4{}, fail(ErrBadSignature, "entry sig requires non-empty signer")
	}
	governed := len(opts.Controllers) > 0 || len(opts.Revoked) > 0
	if sigStr != "" && (len(opts.PubKeys) > 0 || governed) {
		pk := opts.PubKeys[signerStr]
		if pk == "" {
			return EntryV4{}, fail(ErrBadSignature, fmt.Sprintf("missing public key for entry signer %q", signerStr))
		}
		if err := VerifySSHSIG(sigStr, []byte(seal), SSHSIGNamespaceEntry, pk); err != nil {
			return EntryV4{}, err
		}
		if governed {
			_, endorsed := opts.Endorsements[seal]
			isActive := opts.Controllers[signerStr]
			rev, isRev := opts.Revoked[signerStr]
			isHonored := isRev && rev.HonoredSet[seal]
			if !endorsed && !isActive && !isHonored {
				// Per SPEC-1.0 §8.3.3: revoked non-honored or non-controller signatures
				// downgrade runtime provenance by stripping ✓ so Spotlighting treats them as untrusted.
				provStr = strings.TrimSuffix(provStr, "✓")
			}
		}
	} else if strings.HasSuffix(provStr, "✓") {
		// No public key store / governance state was supplied to verify sig; never trust an unverified ✓ badge.
		provStr = strings.TrimSuffix(provStr, "✓")
	}

	// Build typed EntryV4 view from verified maps.
	rec := EntryV4{
		Format:            formatStr,
		ID:                lid,
		HK:                hk,
		EntityID:          eid,
		KeyNS:             stringField(env, "key_ns"),
		Kind:              stringField(env, "kind"),
		TemporalLaw:       tLaw,
		Topic:             stringField(env, "topic"),
		Body:              body,
		RecordedAt:        stringField(env, "recorded_at"),
		SourceType:        stringField(env, "source_type"),
		Provenance:        provStr,
		Confidence:        stringField(env, "confidence"),
		SubjectKey:        stringField(env, "subject_key"),
		KeyBy:             stringField(env, "key_by"),
		KeyGiven:          stringField(env, "key_given"),
		ValidFrom:         stringField(env, "valid_from"),
		Shape:             stringSliceField(env, "shape"),
		AmendTarget:       stringField(env, "target"),
		AmendKey:          stringField(env, "key"),
		AmendAlias:        stringSliceField(env, "alias"),
		AmendFold:         stringField(env, "fold"),
		AmendVerdict:      stringField(env, "verdict"),
		AmendAt:           stringField(env, "at"),
		Supersedes:        stringField(env, "supersedes"),
		AdditionalParents: stringSliceField(env, "additional_parents"),
		ConflictsWith:     stringSliceField(env, "conflicts_with"),
		Annotates:         stringField(env, "annotates"),
		Resolves:          stringSliceField(env, "resolves"),
		EvidenceRefs:      stringSliceField(env, "evidence_refs"),
		PromotedFrom:      stringField(env, "promoted_from"),
		ImportedFrom:      stringField(env, "imported_from"),
		ReviewAt:          stringField(env, "review_at"),
		Scope:             stringField(env, "scope"),
		Normalized:        stringSliceField(env, "normalized"),
		Signer:            signerStr,
		Tags:              stringSliceField(env, "tags"),
		Crit:              crit,
		ContentDigest:     cd,
		ContentHex:        strings.TrimPrefix(cd, "sha256:"),
		OpDigest:          od,
		Seal:              seal,
		Salt:              saltHex,
		SaltBytes:         saltBytes,
		Sig:               sigStr,
		Erased:            erased,
		Envelope:          env,
		ContentMeta:       cm,
		EOpJCS:            string(eOpJCS),
		ContentJCS:        contentJCS,
	}
	if ext, ok := env["extensions"].(map[string]any); ok {
		rec.Extensions = ext
	}
	if etMap, ok := env["event_time"].(map[string]any); ok {
		rec.EventTime = EventTime{
			Basis:     stringField(etMap, "basis"),
			Time:      stringField(etMap, "value"),
			End:       stringField(etMap, "end"),
			Precision: stringField(etMap, "precision"),
		}
	}
	if linMap, ok := env["lineage"].(map[string]any); ok {
		rec.Lineage = &LineageV4{
			Role:    stringField(linMap, "role"),
			Model:   stringField(linMap, "model"),
			Harness: stringField(linMap, "harness"),
		}
		rec.ActorRole = rec.Lineage.Role
		rec.Model = rec.Lineage.Model
		rec.Harness = rec.Lineage.Harness
	}
	if cm != nil {
		rec.Title = stringField(cm, "title")
		rec.Concepts = stringSliceField(cm, "concepts")
		rec.Anchors = stringSliceField(cm, "anchors")
		rec.Quotes = stringSliceField(cm, "quotes")
		rec.Quote = stringField(cm, "quote")
		if rec.Quote != "" && !slices.Contains(rec.Quotes, rec.Quote) {
			rec.Quotes = append(rec.Quotes, rec.Quote)
		}
		if len(rec.Tags) == 0 {
			rec.Tags = stringSliceField(cm, "tags")
		}
	}
	if rec.Actor == "" {
		if rec.Signer != "" {
			rec.Actor = rec.Signer
		} else if rec.Provenance != "" {
			rec.Actor = rec.Provenance
		} else {
			rec.Actor = "agent"
		}
	}

	// Scan canonical text for unescaped invisible Unicode (SPEC-1.0 §2.5.4).
	rec.InvisibleTags = detectInvisibleInEntry(rec)
	return rec, nil
}

func detectInvisibleInEntry(rec EntryV4) []string {
	var allTags []string
	scan := func(s string) {
		if s == "" {
			return
		}
		tags, found := DetectInvisibleUnicode(s)
		if found {
			allTags = append(allTags, tags...)
		}
	}
	scan(rec.Title)
	if !rec.Erased {
		scan(rec.Body)
	}
	for _, s := range rec.Tags {
		scan(s)
	}
	for _, s := range rec.Concepts {
		scan(s)
	}
	for _, s := range rec.Quotes {
		scan(s)
	}
	scan(rec.Quote)
	scan(rec.KeyGiven)
	scan(rec.AmendKey)
	for _, s := range rec.Shape {
		scan(s)
	}
	for _, s := range rec.AmendAlias {
		scan(s)
	}
	if len(allTags) == 0 {
		return nil
	}
	slices.Sort(allTags)
	return slices.Compact(allTags)
}

// FormatEntryV4 serializes an EntryV4 into strict bijective frontmatter + body
// bytes (keys strictly sorted ascending ASCII, Restricted JCS values).
func FormatEntryV4(e EntryV4) ([]byte, error) {
	fm := make(map[string]any, len(e.Envelope)+5)
	for k, v := range e.Envelope {
		if !nonEnvelopeFrontmatterKeys[k] {
			fm[k] = v
		}
	}
	fm["seal"] = e.Seal
	if e.Sig != "" {
		fm["sig"] = e.Sig
	}
	if e.Erased {
		fm["erased"] = true
	} else {
		fm["salt"] = e.Salt
		fm["content_meta"] = e.ContentMeta
	}
	keys := make([]string, 0, len(fm))
	for k := range fm {
		if !isPrintableASCII(k) {
			return nil, fail(ErrCanonNonCanonical, fmt.Sprintf("non-ASCII frontmatter key %q", k))
		}
		keys = append(keys, k)
	}
	slices.Sort(keys)

	var buf bytes.Buffer
	buf.WriteString("---\n")
	for _, k := range keys {
		envMode := k != "content_meta"
		valBytes, err := MarshalJCS(fm[k], envMode)
		if err != nil {
			return nil, err
		}
		buf.WriteString(k)
		buf.WriteString(": ")
		buf.Write(valBytes)
		buf.WriteByte('\n')
	}
	buf.WriteString("---\n\n")
	if e.Erased {
		buf.WriteString(ErasedBodyPlaceholder)
	} else {
		buf.WriteString(normalizeBody(e.Body))
	}
	return buf.Bytes(), nil
}

// ReplayState identifies the outcome of the 4-state idempotent replay algorithm
// per SPEC-1.0 §5.3.
type ReplayState string

const (
	ReplayFirstWrite ReplayState = "first_write"
	ReplayHit        ReplayState = "replay_hit"
)

// ReplayDecision reports the result of EvaluateReplayV4.
type ReplayDecision struct {
	State   ReplayState
	HK      string
	Matched *EntryV4
}

// EvaluateReplayV4 executes the exact 4-state idempotent replay algorithm
// (SPEC-1.0 §5.3):
//  1. No matching k-<hk>.* on disk -> ReplayFirstWrite
//  2. Any matching record is erased -> ZERO-ORACLE short-circuit -> E_ERASED
//     (performs ZERO comparisons against C or eOp!)
//  3. Live record exists and some rec satisfies od(rec.salt, C, eOp) == rec.op_digest -> ReplayHit
//  4. Live record(s) exist and none match -> E_IDEMPOTENCY_CONFLICT
func EvaluateReplayV4(eid, ns, key string, contentObj map[string]any, eOp map[string]any, onDisk []EntryV4) (ReplayDecision, error) {
	hk := EntryKeyHashV4(eid, ns, key)
	if len(onDisk) == 0 {
		return ReplayDecision{State: ReplayFirstWrite, HK: hk}, nil
	}
	// State 4 MUST execute BEFORE inspecting contentObj or eOp (zero-oracle invariant).
	for _, rec := range onDisk {
		if rec.Erased {
			return ReplayDecision{}, fail(ErrErased, "record was cryptographically erased")
		}
	}
	for i := range onDisk {
		rec := onDisk[i]
		_, cDigest, _, err := EntryContentDigestV4(rec.SaltBytes, contentObj)
		if err != nil {
			continue
		}
		_, odDigest, _, err := EntryOpDigestV4(hk, eOp, cDigest)
		if err != nil {
			continue
		}
		if odDigest == rec.OpDigest {
			cp := rec
			return ReplayDecision{State: ReplayHit, HK: hk, Matched: &cp}, nil
		}
	}
	return ReplayDecision{}, detail(ErrIdempotencyConflict, "idempotency key was used for a different payload", "id", "k-"+hk)
}

// EntryConflictReason classifies why active entries entered the Contested set.
type EntryConflictReason string

const (
	ConflictExplicit       EntryConflictReason = "explicit_conflicts_with"
	ConflictSameKeyDiverge EntryConflictReason = "same_key_divergence"
	ConflictSupersedeFork  EntryConflictReason = "concurrent_supersedes_fork"
	ConflictSubjectKey     EntryConflictReason = "unlinked_subject_key"
)

// EntryConflictGroup describes one structural conflict group among active entries.
type EntryConflictGroup struct {
	Reason   EntryConflictReason `json:"reason"`
	Key      string              `json:"key,omitempty"`
	EntryIDs []string            `json:"entry_ids"`
}

// FoldResult captures the pure, deterministic output of FoldEntriesV4 (SPEC-1.0 §5.3–§5.4).
type FoldResult struct {
	Canonical      []EntryV4            `json:"-"`
	ActiveEntries  []EntryV4            `json:"-"`
	Active         []string             `json:"active"`
	Superseded     []string             `json:"superseded"`
	Contested      []string             `json:"contested"`
	ConflictGroups []EntryConflictGroup `json:"conflict_groups,omitempty"`
	Warnings       []string             `json:"warnings"`
	SupersededSet  map[string]bool      `json:"-"`
	ContestedSet   map[string]bool      `json:"-"`
}

// FoldEntriesV4 implements pure, order-independent Standard 1.0 folding:
//   - Cross-branch deduplication for identical (JCS(C), JCS(E_op)) choosing min c
//   - Same-key divergence auto-contested
//   - Dangling reference warnings (W_DANGLING_REF) without failing reads
//   - Bone (state) vs Heart (grain) supersession rules
//   - Automatic structural contested detection across all 4 SPEC-1.0 §5.4 conditions.
func FoldEntriesV4(recs []EntryV4) FoldResult {
	byHK := make(map[string][]EntryV4)
	hkOrder := make([]string, 0)
	allIDs := make(map[string]bool, len(recs))
	for _, r := range recs {
		allIDs[r.ID] = true
		if _, seen := byHK[r.HK]; !seen {
			hkOrder = append(hkOrder, r.HK)
		}
		byHK[r.HK] = append(byHK[r.HK], r)
	}
	slices.Sort(hkOrder)

	warnSet := make(map[string]bool)
	contSet := make(map[string]bool)
	var groups []EntryConflictGroup
	var canon []EntryV4

	for _, hk := range hkOrder {
		grp := byHK[hk]
		var live []EntryV4
		for _, r := range grp {
			if !r.Erased {
				live = append(live, r)
			}
		}
		if len(live) == 0 {
			continue
		}
		// Sort live siblings deterministically by content hex c.
		slices.SortFunc(live, func(a, b EntryV4) int {
			if n := strings.Compare(a.ContentHex, b.ContentHex); n != 0 {
				return n
			}
			return strings.Compare(a.Seal, b.Seal)
		})
		type sigPair struct{ eOp, c string }
		variants := make(map[sigPair]bool, len(live))
		for _, r := range live {
			variants[sigPair{r.EOpJCS, r.ContentJCS}] = true
		}
		if len(variants) == 1 {
			// Identical payload written on two branches with distinct salts: pick min c.
			canon = append(canon, live[0])
		} else {
			// Same hk with differing JCS(C) or JCS(E_op): keep all and mark contested.
			canon = append(canon, live...)
			lid := "k-" + hk
			contSet[lid] = true
			groups = append(groups, EntryConflictGroup{
				Reason:   ConflictSameKeyDiverge,
				Key:      lid,
				EntryIDs: []string{lid},
			})
		}
	}

	// Check dangling parent & entry: evidence references (SPEC-1.0 §5.4.1).
	for _, r := range canon {
		for _, p := range r.Parents() {
			if !allIDs[p] {
				warnSet[WarnDanglingRef] = true
			}
		}
		for _, ref := range r.EvidenceRefs {
			if targetID, ok := strings.CutPrefix(ref, "entry:"); ok && !allIDs[targetID] {
				warnSet[WarnDanglingRef] = true
			}
		}
	}

	// Compute supersession set (state vs grain) in O(N).
	parentTargets := make(map[string]bool)
	grainCorrected := make(map[string]bool)
	for _, o := range canon {
		if o.Kind == "correction" && o.Supersedes != "" && o.Supersedes != o.ID {
			grainCorrected[o.Supersedes] = true
		}
		// Per SPEC-1.0 §5.4.3: a resolution entry (len(resolves) >= 2) supersedes
		// all listed contested variants, including contested grain-law entries.
		if o.Kind == "resolution" && len(o.Resolves) >= 2 {
			for _, rID := range o.Resolves {
				if rID != o.ID {
					grainCorrected[rID] = true
				}
			}
		}
		for _, p := range o.Parents() {
			if p != o.ID {
				parentTargets[p] = true
			}
		}
	}
	supSet := make(map[string]bool)
	for _, t := range canon {
		if t.EffectiveTemporalLaw() == "grain" {
			if grainCorrected[t.ID] {
				supSet[t.ID] = true
			}
		} else if parentTargets[t.ID] {
			supSet[t.ID] = true
		}
	}

	var activeEntries []EntryV4
	activeIDSet := make(map[string]bool)
	for _, r := range canon {
		if !supSet[r.ID] {
			activeEntries = append(activeEntries, r)
			activeIDSet[r.ID] = true
		}
	}

	// Automatic structural contested detection (SPEC-1.0 §5.4.2):
	// (a) explicit conflicts_with among active entries
	// (b) same-key divergence (already in contSet)
	// (c) concurrent sibling supersedes targeting same parent p
	// (d) >=2 active state entries sharing non-empty subject_key
	byParent := make(map[string]map[string]bool)
	bySubject := make(map[string]map[string]bool)
	explicitPairs := make(map[string]bool)

	for _, r := range activeEntries {
		for _, c := range r.ConflictsWith {
			if activeIDSet[c] {
				contSet[r.ID] = true
				contSet[c] = true
				a, b := r.ID, c
				if a > b {
					a, b = b, a
				}
				pk := a + "<>" + b
				if !explicitPairs[pk] {
					explicitPairs[pk] = true
					groups = append(groups, EntryConflictGroup{
						Reason:   ConflictExplicit,
						EntryIDs: []string{a, b},
					})
				}
			}
		}
		if r.Supersedes != "" {
			if byParent[r.Supersedes] == nil {
				byParent[r.Supersedes] = make(map[string]bool)
			}
			byParent[r.Supersedes][r.ID] = true
		}
		if r.EffectiveTemporalLaw() == "state" {
			if sk := slotKeyOf(r, AmendOverlay{}); sk != "" {
				if bySubject[sk] == nil {
					bySubject[sk] = make(map[string]bool)
				}
				bySubject[sk][r.ID] = true
			}
		}
	}

	parentKeys := sortedMapKeys(byParent)
	for _, p := range parentKeys {
		ids := sortedSetKeys(byParent[p])
		if len(ids) >= 2 {
			for _, id := range ids {
				contSet[id] = true
			}
			groups = append(groups, EntryConflictGroup{
				Reason:   ConflictSupersedeFork,
				Key:      p,
				EntryIDs: ids,
			})
		}
	}

	subjKeys := sortedMapKeys(bySubject)
	for _, s := range subjKeys {
		ids := sortedSetKeys(bySubject[s])
		if len(ids) >= 2 {
			for _, id := range ids {
				contSet[id] = true
			}
			groups = append(groups, EntryConflictGroup{
				Reason:   ConflictSubjectKey,
				Key:      s,
				EntryIDs: ids,
			})
		}
	}

	// Only active IDs remain in Contested (resolved/superseded IDs are cleared).
	activeContested := make(map[string]bool)
	for id := range contSet {
		if activeIDSet[id] {
			activeContested[id] = true
		}
	}

	return FoldResult{
		Canonical:      canon,
		ActiveEntries:  activeEntries,
		Active:         sortedSetKeys(activeIDSet),
		Superseded:     sortedSetKeys(supSet),
		Contested:      sortedSetKeys(activeContested),
		ConflictGroups: groups,
		Warnings:       sortedSetKeys(warnSet),
		SupersededSet:  supSet,
		ContestedSet:   activeContested,
	}
}

func sortedMapKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}

func stringField(m map[string]any, key string) string {
	s, _ := m[key].(string)
	return s
}

func stringSliceField(m map[string]any, key string) []string {
	raw, ok := m[key].([]any)
	if !ok || len(raw) == 0 {
		return nil
	}
	out := make([]string, 0, len(raw))
	for _, item := range raw {
		if s, ok := item.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

func toAnySlice(ss []string) []any {
	out := make([]any, len(ss))
	for i, s := range ss {
		out[i] = s
	}
	return out
}

// ParseReviewAt parses a review_at value accepting either YYYY-MM-DD (interpreted
// as UTC midnight) or an RFC 3339 timestamp with explicit timezone.
func ParseReviewAt(value string) (time.Time, error) {
	if dateOnlyPattern.MatchString(value) {
		t, err := time.Parse("2006-01-02", value)
		if err != nil {
			return time.Time{}, fail(ErrInvalidTime, "invalid review_at date")
		}
		return t.UTC(), nil
	}
	t, err := parseZonedTime(value)
	if err != nil {
		return time.Time{}, fail(ErrInvalidTime, "review_at must be YYYY-MM-DD or RFC 3339 with zone")
	}
	return t.UTC(), nil
}

func parseZonedTime(value string) (time.Time, error) {
	if !zonedTime.MatchString(value) {
		return time.Time{}, invalidTimeError(value)
	}
	t, err := time.Parse(time.RFC3339Nano, value)
	if err != nil {
		return time.Time{}, invalidTimeError(value)
	}
	return t, nil
}

func invalidTimeError(raw string) error {
	if dateOnlyPattern.MatchString(raw) {
		return fail(ErrInvalidTime, fmt.Sprintf(
			"explicit RFC 3339 UTC timestamp required (got %q; use e.g. \"%sT00:00:00Z\" or \"%sT23:59:59Z\")",
			raw, raw, raw,
		))
	}
	return fail(ErrInvalidTime, fmt.Sprintf(
		"explicit RFC 3339 UTC timestamp required (got %q; example: \"2026-12-09T00:00:00Z\")",
		raw,
	))
}

func (e EventTime) validate() error {
	if e.Basis == "" && e.Time == "" && e.End == "" && e.Precision == "" {
		return nil
	}
	if e.Basis == "unknown" || e.Precision == "unknown" {
		if e.Time == "" && e.End == "" {
			return nil
		}
		return fail(ErrInvalidTime, "unknown event_time must not carry timestamps")
	}
	if !oneOf(e.Basis, "exact", "date", "approximate", "unknown", "clock", "git-committer-date", "git-tagger-date", "file-mtime", "file-birthtime", "told", "signal-observed-at") && !IsReverseDNSKey(e.Basis) {
		return fail(ErrInvalidTime, fmt.Sprintf("invalid event_time.basis %q", e.Basis))
	}
	if e.Time != "" {
		if dateOnlyPattern.MatchString(e.Time) && (e.Basis == "date" || e.Precision == "day") {
			if _, err := time.Parse("2006-01-02", e.Time); err != nil {
				return fail(ErrInvalidTime, "invalid event_time date")
			}
		} else {
			t, err := parseZonedTime(e.Time)
			if err != nil {
				return err
			}
			if e.End != "" {
				end, err := parseZonedTime(e.End)
				if err != nil {
					return err
				}
				if end.Before(t) {
					return fail(ErrInvalidTime, "event_time end must not precede start")
				}
			}
		}
	}
	return nil
}

func validEvidence(ref string) bool {
	prefix, value, ok := strings.Cut(ref, ":")
	if !ok || !singleLine(value, 512) {
		return false
	}
	switch prefix {
	case "entry":
		return IsEntryID(value)
	case "proposal":
		return proposalIDPattern.MatchString(value)
	case "law":
		return IsLawID(value)
	case "session":
		return ValidSessionRef(value)
	case "git-commit":
		return gitCommitHexPattern.MatchString(value)
	case "file-sha256":
		return hex64.MatchString(value)
	case "git-tag", "signal", "ext", "ext-entry":
		return true
	}
	return false
}

func sortedUnique(values []string) bool {
	for i := 1; i < len(values); i++ {
		if values[i] <= values[i-1] {
			return false
		}
	}
	return true
}

// BuildEntryV4Input configures creation of a new Standard 1.0 entry@4 record.
type BuildEntryV4Input struct {
	EntityID          string
	Namespace         string
	IdempotencyKey    string
	Kind              string
	TemporalLaw       string
	Topic             string
	Title             string
	Body              string
	Tags              []string
	Concepts          []string
	Anchors           []string
	Quotes            []string
	EventTime         EventTime
	RecordedAt        string
	SourceType        string
	Provenance        string
	Confidence        string
	SubjectKey        string
	KeyBy             string
	KeyGiven          string
	ValidFrom         string
	Shape             []string
	Quote             string
	AmendTarget       string
	AmendKey          string
	AmendAlias        []string
	AmendFold         string
	AmendVerdict      string
	AmendAt           string
	Supersedes        string
	AdditionalParents []string
	ConflictsWith     []string
	Annotates         string
	Resolves          []string
	EvidenceRefs      []string
	PromotedFrom      string
	ImportedFrom      string
	ReviewAt          string
	Scope             string
	Lineage           *LineageV4
	Signer            string
	Sig               string
	SignFunc          func(seal string) (string, error)
	SignerPubKey      string
	Extensions        map[string]any
	ExtraEnvelope     map[string]any
	ExtraContentMeta  map[string]any
	SaltOverride      []byte // optional 16B override for deterministic tests
}

// BuildEntryV4 constructs a Standard 1.0 entry@4, normalizing invisible Unicode
// across all text fields BEFORE computing C and c, recording normalized:[] tags,
// and computing all 6 salted cryptographic equations.
func BuildEntryV4(in BuildEntryV4Input) (EntryV4, []byte, error) {
	if !IsEID2(in.EntityID) {
		return EntryV4{}, nil, fail(ErrInvalidRequest, "invalid entity_id (eid2 required)")
	}
	ns := strings.TrimSpace(in.Namespace)
	if ns == "" {
		ns = "auto"
	}
	key := in.IdempotencyKey
	if key == "" {
		var err error
		key, err = cryptoRandHex(16)
		if err != nil {
			return EntryV4{}, nil, err
		}
	}
	tLaw := in.TemporalLaw
	if tLaw == "" {
		if IsGrainKind(in.Kind) {
			tLaw = "grain"
		} else {
			tLaw = "state"
		}
	}
	if tLaw != "state" && tLaw != "grain" {
		return EntryV4{}, nil, fail(ErrInvalidRequest, "temporal_law must be state or grain")
	}
	if in.Kind == "" {
		return EntryV4{}, nil, fail(ErrInvalidRequest, "entry kind is required")
	}
	recordedAt := in.RecordedAt
	if recordedAt == "" {
		recordedAt = time.Now().UTC().Format(time.RFC3339)
	}
	if !IsRFC3339UTC(recordedAt) {
		return EntryV4{}, nil, fail(ErrInvalidTime, "recorded_at must be RFC 3339 UTC")
	}
	if err := in.EventTime.validate(); err != nil {
		return EntryV4{}, nil, err
	}
	if in.ReviewAt != "" {
		if _, err := ParseReviewAt(in.ReviewAt); err != nil {
			return EntryV4{}, nil, err
		}
	}
	if in.ImportedFrom != "" && !IsReverseDNSKey(in.ImportedFrom) {
		return EntryV4{}, nil, fail(ErrInvalidRequest, "imported_from must match <reverse-dns>:<key>")
	}

	// Mandatory invisible Unicode sanitization BEFORE computing C and c (SPEC-1.0 §2.5).
	normTagSet := make(map[string]bool)
	normStr := func(s string) string {
		clean, tags := NormalizeInvisibleUnicode(s)
		for _, t := range tags {
			normTagSet[t] = true
		}
		return clean
	}
	normSlice := func(ss []string) []string {
		if len(ss) == 0 {
			return nil
		}
		out := make([]string, 0, len(ss))
		for _, s := range ss {
			if c := strings.TrimSpace(normStr(s)); c != "" {
				out = append(out, c)
			}
		}
		slices.Sort(out)
		return slices.Compact(out)
	}

	title := NormalizeNFC(strings.TrimSpace(normStr(in.Title)))
	if !singleLine(title, 256) {
		return EntryV4{}, nil, fail(ErrInvalidRequest, "entry title must be non-empty single-line UTF-8 <= 256 bytes")
	}
	body := normalizeBody(normStr(in.Body))
	if len(body) > maxEntryBytes {
		return EntryV4{}, nil, fail(ErrBudget, "entry body exceeds 4 MiB")
	}

	tags := normSlice(in.Tags)
	concepts := normalizeConceptList(in.Concepts, normStr)
	anchors := normSlice(in.Anchors)
	quotes := make([]string, 0, len(in.Quotes))
	for _, q := range in.Quotes {
		if cq := strings.TrimSpace(normStr(q)); cq != "" {
			quotes = append(quotes, cq)
		}
	}
	quote := strings.TrimSpace(normStr(in.Quote))
	shapeList := normSlice(in.Shape)
	amendAlias := normSlice(in.AmendAlias)
	evRefs := normSlice(in.EvidenceRefs)
	addParents := normSlice(in.AdditionalParents)
	conflicts := normSlice(in.ConflictsWith)
	resolves := normSlice(in.Resolves)

	// Build content_meta & C = content_meta U {"body": body}.
	cm := make(map[string]any, 6)
	for k, v := range in.ExtraContentMeta {
		if k != "body" {
			cm[k] = v
		}
	}
	cm["title"] = title
	if len(concepts) > 0 {
		cm["concepts"] = toAnySlice(concepts)
	}
	if len(anchors) > 0 {
		cm["anchors"] = toAnySlice(anchors)
	}
	if len(quotes) > 0 {
		cm["quotes"] = toAnySlice(quotes)
	}
	if quote != "" {
		cm["quote"] = quote
	}
	cObj := make(map[string]any, len(cm)+1)
	for k, v := range cm {
		cObj[k] = v
	}
	cObj["body"] = body

	// Equation (1): hk.
	hk := EntryKeyHashV4(in.EntityID, ns, key)
	lid := "k-" + hk

	// Equation (2): salt16 from OS CSPRNG.
	var salt16 []byte
	if len(in.SaltOverride) == 16 {
		salt16 = slices.Clone(in.SaltOverride)
	} else {
		var err error
		salt16, err = cryptoRandBytes(16)
		if err != nil {
			return EntryV4{}, nil, err
		}
	}
	saltHex := hex.EncodeToString(salt16)

	// Equation (3): salted content commitment c.
	cHex, cDigest, _, err := EntryContentDigestV4(salt16, cObj)
	if err != nil {
		return EntryV4{}, nil, err
	}

	// Build E_op & E_full.
	env := make(map[string]any, 24)
	for k, v := range in.ExtraEnvelope {
		if !nonEnvelopeFrontmatterKeys[k] {
			env[k] = v
		}
	}
	env["crit"] = []any{}
	env["entity_id"] = in.EntityID
	env["format"] = EntryV4Format
	env["id"] = lid
	env["key_ns"] = ns
	env["kind"] = in.Kind
	env["temporal_law"] = tLaw
	if in.Topic != "" {
		env["topic"] = in.Topic
	}
	if in.EventTime.Basis != "" || in.EventTime.Time != "" {
		et := map[string]any{}
		basis := in.EventTime.Basis
		if basis == "" {
			basis = "exact"
		}
		et["basis"] = basis
		if in.EventTime.Time != "" {
			et["value"] = in.EventTime.Time
		}
		if in.EventTime.End != "" {
			et["end"] = in.EventTime.End
		}
		if in.EventTime.Precision != "" {
			et["precision"] = in.EventTime.Precision
		}
		env["event_time"] = et
	}
	if in.SourceType != "" {
		env["source_type"] = in.SourceType
	}
	if in.Provenance != "" {
		env["provenance"] = in.Provenance
	}
	if in.Confidence != "" {
		env["confidence"] = in.Confidence
	}
	if len(tags) > 0 {
		env["tags"] = toAnySlice(tags)
	}
	if in.SubjectKey != "" {
		env["subject_key"] = in.SubjectKey
	}
	if in.KeyBy != "" {
		env["key_by"] = in.KeyBy
	}
	if in.KeyGiven != "" {
		env["key_given"] = normStr(in.KeyGiven)
	}
	if in.ValidFrom != "" {
		env["valid_from"] = in.ValidFrom
	}
	if len(shapeList) > 0 {
		env["shape"] = toAnySlice(shapeList)
	}
	if in.AmendTarget != "" {
		env["target"] = in.AmendTarget
	}
	if in.AmendKey != "" {
		env["key"] = normStr(in.AmendKey)
	}
	if len(amendAlias) > 0 {
		env["alias"] = toAnySlice(amendAlias)
	}
	if in.AmendFold != "" {
		env["fold"] = in.AmendFold
	}
	if in.AmendVerdict != "" {
		env["verdict"] = in.AmendVerdict
	}
	if in.AmendAt != "" {
		env["at"] = in.AmendAt
	}
	if in.Supersedes != "" {
		env["supersedes"] = in.Supersedes
	}
	if len(addParents) > 0 {
		env["additional_parents"] = toAnySlice(addParents)
	}
	if len(conflicts) > 0 {
		env["conflicts_with"] = toAnySlice(conflicts)
	}
	if in.Annotates != "" {
		env["annotates"] = in.Annotates
	}
	if len(resolves) > 0 {
		env["resolves"] = toAnySlice(resolves)
	}
	if len(evRefs) > 0 {
		env["evidence_refs"] = toAnySlice(evRefs)
	}
	if in.PromotedFrom != "" {
		env["promoted_from"] = in.PromotedFrom
	}
	if in.ImportedFrom != "" {
		env["imported_from"] = in.ImportedFrom
	}
	if in.ReviewAt != "" {
		env["review_at"] = in.ReviewAt
	}
	if in.Scope != "" {
		env["scope"] = in.Scope
	}
	if in.Lineage != nil && (in.Lineage.Role != "" || in.Lineage.Model != "" || in.Lineage.Harness != "") {
		lin := map[string]any{}
		if in.Lineage.Role != "" {
			lin["role"] = normStr(in.Lineage.Role)
		}
		if in.Lineage.Model != "" {
			lin["model"] = normStr(in.Lineage.Model)
		}
		if in.Lineage.Harness != "" {
			lin["harness"] = normStr(in.Lineage.Harness)
		}
		env["lineage"] = lin
	}
	if len(normTagSet) > 0 {
		env["normalized"] = toAnySlice(sortedSetKeys(normTagSet))
	}
	if len(in.Extensions) > 0 {
		env["extensions"] = in.Extensions
	}

	// Equation (4): op_digest over (hk, JCS(E_op), content).
	eOp := extractEOp(env)
	_, odDigest, _, err := EntryOpDigestV4(hk, eOp, cDigest)
	if err != nil {
		return EntryV4{}, nil, err
	}

	// Equations (5)-(6): complete E_full and compute seal.
	env["content"] = cDigest
	env["op_digest"] = odDigest
	env["recorded_at"] = recordedAt
	if in.Signer != "" {
		env["signer"] = in.Signer
	}
	_, sealDigest, _, err := EntrySealV4(env)
	if err != nil {
		return EntryV4{}, nil, err
	}

	sigStr := in.Sig
	if sigStr == "" && in.SignFunc != nil {
		sigStr, err = in.SignFunc(sealDigest)
		if err != nil {
			return EntryV4{}, nil, err
		}
	}

	draft := EntryV4{
		Envelope:    env,
		ContentMeta: cm,
		Body:        body,
		Salt:        saltHex,
		Seal:        sealDigest,
		Sig:         sigStr,
	}
	raw, err := FormatEntryV4(draft)
	if err != nil {
		return EntryV4{}, nil, err
	}
	verifyOpts := VerifyEntryV4Options{ExpectedEID: in.EntityID}
	if strings.TrimSpace(in.SignerPubKey) != "" && in.Signer != "" {
		verifyOpts.PubKeys = map[string]string{in.Signer: strings.TrimSpace(in.SignerPubKey)}
	}
	parsed, err := ParseEntryV4(raw, verifyOpts)
	if err != nil {
		return EntryV4{}, nil, err
	}
	parsed.RelPath = EntryRelPathV4(hk, cHex)
	return parsed, raw, nil
}

func normalizeConceptList(raw []string, norm func(string) string) []string {
	if len(raw) == 0 {
		return nil
	}
	seen := make(map[string]bool, len(raw))
	out := make([]string, 0, len(raw))
	for _, item := range raw {
		c := NormalizeNFC(strings.TrimSpace(norm(item)))
		if c == "" || len(c) > 96 || strings.ContainsAny(c, "\n\r\x00") {
			continue
		}
		// Lowercase pure ASCII concept slugs for canonical convergence while preserving non-ASCII aliases.
		if isPrintableASCII(c) {
			c = strings.ToLower(c)
		}
		if !seen[c] {
			seen[c] = true
			out = append(out, c)
		}
	}
	slices.Sort(out)
	return out
}
