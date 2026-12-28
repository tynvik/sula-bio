package bio

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"runtime"
	"runtime/debug"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/tynvik/sula-bio/internal/store"
)

const (
	// WorldIndexVersion is bumped whenever the derived index schema or anchor
	// extraction logic upgrades; older cached indexes are rebuilt automatically.
	WorldIndexVersion  = "sula-bio/world-index@5"
	worldIndexFileName = "world_index.json"
	maxWorldIndexBytes = 128 << 20

	maxAnchorsPerEntry = 64
	maxAnchorsPerTurn  = 16
)

const (
	NodeKindLaw     uint8 = 0
	NodeKindEntry   uint8 = 1
	NodeKindSession uint8 = 2
)

// IndexedNode represents one interned node (standing law, ledger entry, or
// session turn) inside a compact world-index@3 graph.
type IndexedNode struct {
	Kind       uint8  `json:"k"`
	Ref        string `json:"r"`
	Superseded bool   `json:"s,omitempty"`
}

// CanonicalRef returns the canonical cross-entity node ref ("law:<id>",
// "entry:<id>", or "session:<id>#turn:<n>").
func (n IndexedNode) CanonicalRef() string {
	switch n.Kind {
	case NodeKindLaw:
		return "law:" + n.Ref
	case NodeKindEntry:
		return "entry:" + n.Ref
	default:
		return n.Ref
	}
}

// WorldIndexStats summarizes anchor coverage inside a derived world index.
type WorldIndexStats struct {
	TotalAnchors    int `json:"total_anchors"`
	PathAnchors     int `json:"path_anchors"`
	ErrorAnchors    int `json:"error_anchors"`
	SymbolAnchors   int `json:"symbol_anchors"`
	TermAnchors     int `json:"term_anchors,omitempty"`
	TopicAnchors    int `json:"topic_anchors"`
	TagAnchors      int `json:"tag_anchors"`
	SubjectAnchors  int `json:"subject_anchors"`
	IndexedEntries  int `json:"indexed_entries"`
	IndexedLaws     int `json:"indexed_laws"`
	IndexedSessions int `json:"indexed_sessions"`
	IndexedTurns    int `json:"indexed_turns"`
	GraphNodes      int `json:"graph_nodes,omitempty"`
	GraphEdges      int `json:"graph_edges,omitempty"`
}

// WorldIndex is a disposable, deterministically rebuildable string-interned
// bipartite graph index stored strictly inside <LocalCacheDir>/world_index.json (0600).
// Forward (AnchorNodes) and reverse (NodeAnchors) adjacency lists use compact
// int32 indices into Nodes and Anchors with zero materialized O(k^2) cooccurrence.
type WorldIndex struct {
	IndexVersion   string          `json:"index_version"`
	EntityID       string          `json:"entity_id"`
	LedgerHead     string          `json:"ledger_head"`
	LawsHead       string          `json:"laws_head"`
	SessionsDigest string          `json:"sessions_digest"`
	GovDigest      string          `json:"gov_digest,omitempty"`
	ConceptDigest  string          `json:"concept_digest,omitempty"`
	BuiltAt        string          `json:"built_at"`
	Nodes          []IndexedNode   `json:"nodes"`
	Anchors        []string        `json:"anchors"`
	AnchorNodes    [][]int32       `json:"anchor_nodes"`
	NodeAnchors    [][]int32       `json:"node_anchors"`
	Stats          WorldIndexStats `json:"stats"`
}

// ValidStructure verifies sorted unique anchors, internal array alignment,
// posting bounds, and bidirectional AnchorNodes <-> NodeAnchors symmetry (S2-4).
func (idx WorldIndex) ValidStructure() bool {
	if len(idx.Anchors) != len(idx.AnchorNodes) || len(idx.Nodes) != len(idx.NodeAnchors) {
		return false
	}
	for i := 1; i < len(idx.Anchors); i++ {
		if idx.Anchors[i] <= idx.Anchors[i-1] {
			return false
		}
	}
	nNodes := int32(len(idx.Nodes))
	nAnchors := int32(len(idx.Anchors))
	allSorted := true
	totalAnchorEdges := 0
	for _, list := range idx.AnchorNodes {
		totalAnchorEdges += len(list)
		var prev int32 = -1
		for _, nid := range list {
			if nid < 0 || nid >= nNodes {
				return false
			}
			if nid <= prev {
				allSorted = false
			}
			prev = nid
		}
	}
	totalNodeEdges := 0
	for _, list := range idx.NodeAnchors {
		totalNodeEdges += len(list)
		var prev int32 = -1
		for _, aid := range list {
			if aid < 0 || aid >= nAnchors {
				return false
			}
			if aid <= prev {
				allSorted = false
			}
			prev = aid
		}
	}
	if allSorted {
		if totalAnchorEdges != totalNodeEdges {
			return false
		}
		cursors := make([]int32, len(idx.Anchors))
		for nid, list := range idx.NodeAnchors {
			n32 := int32(nid)
			for _, aid := range list {
				aList := idx.AnchorNodes[aid]
				c := int(cursors[aid])
				if c >= len(aList) || aList[c] != n32 {
					return false
				}
				cursors[aid] = int32(c + 1)
			}
		}
		return true
	}
	for aid, list := range idx.AnchorNodes {
		for _, nid := range list {
			if !slices.Contains(idx.NodeAnchors[nid], int32(aid)) {
				return false
			}
		}
	}
	for nid, list := range idx.NodeAnchors {
		for _, aid := range list {
			if !slices.Contains(idx.AnchorNodes[aid], int32(nid)) {
				return false
			}
		}
	}
	return true
}

// LookupAnchor finds the interned anchor ID via binary search over sorted Anchors.
func (idx WorldIndex) LookupAnchor(anchor string) (int, bool) {
	i, ok := slices.BinarySearch(idx.Anchors, anchor)
	return i, ok
}

// AnchorDegree returns the node degree for interned anchor index aid.
func (idx WorldIndex) AnchorDegree(aid int) int {
	if aid < 0 || aid >= len(idx.AnchorNodes) {
		return 0
	}
	return len(idx.AnchorNodes[aid])
}

// WorldIndexMeta holds lightweight status metadata read from disk without writing.
type WorldIndexMeta struct {
	Present          bool            `json:"present"`
	IndexVersion     string          `json:"index_version,omitempty"`
	CurrentVersion   string          `json:"current_version"`
	Stale            bool            `json:"stale"`
	BaseStale        bool            `json:"base_stale"`
	DeltaSegments    int             `json:"delta_segments"`
	CompactionNeeded bool            `json:"compaction_needed"`
	StaleReasons     []string        `json:"stale_reasons"`
	Stats            WorldIndexStats `json:"stats"`
}

// SessionsDigest computes a deterministic content fingerprint across all
// validated sessions so any new turn automatically invalidates derived caches.
func SessionsDigest(records []SessionFileRecord) string {
	sorted := slices.Clone(records)
	slices.SortFunc(sorted, func(a, b SessionFileRecord) int {
		return strings.Compare(a.SessionID, b.SessionID)
	})
	var framed []byte
	for _, rec := range sorted {
		if len(rec.Parsed.Turns) == 0 {
			continue
		}
		framed = append(framed, FrameTupleV3(rec.SessionID, strconv.Itoa(len(rec.Parsed.Turns)), rec.Parsed.HeadSHA)...)
	}
	return digest(append([]byte("sula-bio/sessions-digest@1\n"), framed...))
}

var (
	redactedPlaceholderPattern = regexp.MustCompile(`\[REDACTED(?::[A-Za-z0-9_.-]+)?\]`)
	isoTimestampPrefixPattern  = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}[T_-]\d{2}`)
	uuidPrefixPattern          = regexp.MustCompile(`(?i)^[0-9a-f]{8}-[0-9a-f]{4}(?:-[0-9a-f]{4})?`)

	backtickPattern      = regexp.MustCompile("`([^`\n]{2,140})`")
	relPathPattern       = regexp.MustCompile(`(?:^|[\s("'\[\{,;:（【])(\.?/?(?:[A-Za-z0-9._-]+/)+[A-Za-z0-9._-]+\.[A-Za-z0-9]{1,10})(?:$|[\s)"'\]\},;:）】。，！？])`)
	bareFilePattern      = regexp.MustCompile(`(?:^|[\s("'\[\{,;:（【])([A-Za-z0-9._-]+\.(?:go|md|json|jsonl|toml|yaml|yml|sh|py|ts|tsx|js|jsx|sql|rs|c|h|cpp|css|html|lock)|Makefile|Dockerfile|go\.mod|go\.sum)(?:$|[\s)"'\]\},;:）】。，！？])`)
	errCodePattern       = regexp.MustCompile(`\b(E_[A-Z][A-Z0-9_]{2,48})\b`)
	errnoPattern         = regexp.MustCompile(`\b(ENOSPC|EXDEV|EROFS|EACCES|EPERM|ENOENT|EEXIST|EWOULDBLOCK|EAGAIN|EINTR|EMFILE|ELOOP|ESTALE|EINVAL|EIO|EBUSY|ENOTEMPTY|ETIMEDOUT|ECONNREFUSED|EPIPE|ENOMEM|ENAMETOOLONG)\b`)
	camelSymPattern      = regexp.MustCompile(`\b([A-Z][a-z0-9]+[A-Z][A-Za-z0-9]*)\b`)
	lowerCamelSymPattern = regexp.MustCompile(`\b([a-z]{1,8}[A-Z][A-Za-z0-9]{1,32})\b`)
	techAcronymPattern   = regexp.MustCompile(`\b([A-Z][A-Z0-9]{2,15})\b`)
	pkgSymPattern        = regexp.MustCompile(`\b([a-z][a-z0-9_]{1,24}\.[A-Z][A-Za-z0-9_]{1,48})\b`)
	snakeSymPattern      = regexp.MustCompile(`\b([a-z][a-z0-9]{1,20}_[a-z0-9_]{2,40})\b`)
	symTokenPattern      = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_.-]{2,64}$`)
)

func stripRedactedPlaceholders(text string) string {
	if !strings.Contains(text, "[REDACTED") {
		return text
	}
	return redactedPlaceholderPattern.ReplaceAllString(text, " ")
}

func isPureHexToken(s string) bool {
	if len(s) == 0 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return true
}

func hasASCIIDigit(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= '0' && s[i] <= '9' {
			return true
		}
	}
	return false
}

// isNoisyIdentifier filters non-semantic machine IDs, redaction markers,
// timestamps, UUID fragments, and >=8-char hex hashes out of the anchor pool.
func isNoisyIdentifier(raw string) bool {
	s := strings.TrimSpace(raw)
	if s == "" {
		return true
	}
	low := strings.ToLower(s)
	if low == "redacted" || strings.HasPrefix(low, "redacted:") || strings.Contains(low, "[redacted") {
		return true
	}
	if isoTimestampPrefixPattern.MatchString(s) {
		return true
	}
	if uuidPrefixPattern.MatchString(s) {
		return true
	}
	// Pure hex strings >= 8 chars with mixed digits (or >= 12 pure hex chars).
	if len(s) >= 8 && isPureHexToken(s) && (hasASCIIDigit(s) || len(s) >= 12) {
		return true
	}
	// Prefixed machine IDs such as agy_b034e5cc90, sess-a1b2c3d4e5, e-0123456789abcdef.
	for _, sep := range []byte{'_', '-'} {
		if idx := strings.LastIndexByte(s, sep); idx > 0 && idx+1 < len(s) {
			tail := s[idx+1:]
			if len(tail) >= 8 && isPureHexToken(tail) && (hasASCIIDigit(tail) || len(tail) >= 12) {
				return true
			}
		}
	}
	// Also reject multi-part tokens containing any >=8-char hex-with-digit segment
	// (e.g. "2026-11-30T12-34-56Z--transcript-b034e5cc90" or "turn_a1b2c3d4_01").
	if strings.ContainsAny(s, "_-") {
		parts := strings.FieldsFunc(s, func(r rune) bool { return r == '_' || r == '-' })
		for _, p := range parts {
			if len(p) >= 8 && isPureHexToken(p) && hasASCIIDigit(p) {
				return true
			}
		}
	}
	return false
}

var ignoredSymbols = map[string]bool{
	"true": true, "false": true, "null": true, "none": true, "nil": true,
	"http": true, "https": true, "utf-8": true, "json": true, "jsonl": true,
	"yaml": true, "toml": true, "todo": true, "note": true, "info": true,
	"warn": true, "error": true, "user": true, "assistant": true, "system": true,
	"core": true, "main": true, "test": true, "full": true, "readonly": true,
	"guard": true, "default": true, "string": true, "bool": true, "int": true,
	"the": true, "and": true, "for": true, "not": true, "all": true, "new": true,
	"old": true, "yes": true, "use": true, "run": true, "set": true, "get": true,
	"add": true, "end": true, "one": true, "two": true, "any": true, "may": true,
	"can": true, "out": true, "now": true, "top": true, "low": true, "max": true,
	"min": true, "fix": true, "bug": true, "doc": true, "api": true, "url": true,
	"uri": true, "log": true, "err": true, "str": true, "var": true, "key": true,
	"val": true, "obj": true, "cmd": true, "opt": true, "arg": true, "dir": true,
	"src": true, "dst": true, "tmp": true, "pid": true, "uid": true, "gid": true,
	"utc": true, "eof": true, "nan": true, "inf": true, "fail": true, "pass": true,
	"html": true, "text": true, "file": true, "path": true, "code": true, "host": true,
	"read": true, "only": true, "cli": true, "redacted": true,
}

var pathExtensions = map[string]bool{
	".go": true, ".md": true, ".json": true, ".jsonl": true, ".toml": true,
	".yaml": true, ".yml": true, ".sh": true, ".py": true, ".ts": true,
	".tsx": true, ".js": true, ".jsx": true, ".sql": true, ".rs": true,
	".c": true, ".h": true, ".cpp": true, ".css": true, ".html": true,
	".txt": true, ".conf": true, ".cfg": true, ".env": true, ".lock": true,
	".mod": true, ".sum": true, ".xml": true, ".csv": true, ".ini": true,
}

func cleanRelPathAnchor(raw string) (string, bool) {
	p := strings.TrimSpace(raw)
	p = strings.Trim(p, `"'()[]{}<>.,;:`)
	if p == "" || len(p) > 200 {
		return "", false
	}
	if strings.Contains(p, "://") || strings.HasPrefix(p, "http") || strings.HasPrefix(p, "bio:") {
		return "", false
	}
	if strings.HasPrefix(p, "/") || strings.Contains(p, "..") || strings.ContainsAny(p, " \t\n\r\\?*") {
		return "", false
	}
	p = strings.TrimPrefix(p, "./")
	p = path.Clean(p)
	if p == "." || p == "" || strings.HasPrefix(p, "../") {
		return "", false
	}
	// Reject version strings like v0.5.0 or numbers like 1.2.3.
	if strings.HasPrefix(p, "v") && !strings.Contains(p, "/") {
		ext := strings.ToLower(path.Ext(p))
		if !pathExtensions[ext] {
			return "", false
		}
	}
	base := path.Base(p)
	ext := strings.ToLower(path.Ext(base))
	if !strings.Contains(p, "/") {
		if base != "Makefile" && base != "Dockerfile" && base != "go.mod" && base != "go.sum" && !pathExtensions[ext] {
			return "", false
		}
	}
	stem := strings.TrimSuffix(base, path.Ext(base))
	if isNoisyIdentifier(stem) {
		return "", false
	}
	return p, true
}

// ExtractTextAnchors deterministically extracts normalized hard anchors
// (path:, error:, symbol:) from free text with zero external dependencies,
// stripping redaction placeholders and filtering hash/UUID noise.
func ExtractTextAnchors(text string) []string {
	text = stripRedactedPlaceholders(text)
	if strings.TrimSpace(text) == "" {
		return nil
	}
	found := map[string]bool{}
	add := func(anchor string) {
		if anchor != "" {
			found[anchor] = true
		}
	}
	addSymbol := func(sym string) {
		if sym == "" || ignoredSymbols[strings.ToLower(sym)] || isNoisyIdentifier(sym) {
			return
		}
		add("symbol:" + sym)
	}

	// 1. Backtick spans often contain exact file paths, error codes, symbols, or CLI commands.
	for _, m := range backtickPattern.FindAllStringSubmatch(text, -1) {
		span := strings.TrimSpace(m[1])
		if span == "" {
			continue
		}
		if strings.HasPrefix(span, "sula-bio ") {
			fields := strings.Fields(span)
			if len(fields) >= 2 && !strings.HasPrefix(fields[1], "-") && symTokenPattern.MatchString(fields[1]) {
				addSymbol("sula-bio-" + fields[1])
			}
			continue
		}
		if errCodePattern.MatchString(span) && !strings.ContainsAny(span, " \t/") {
			add("error:" + span)
			continue
		}
		if errnoPattern.MatchString(span) && !strings.ContainsAny(span, " \t/") {
			add("error:" + span)
			continue
		}
		if cp, ok := cleanRelPathAnchor(span); ok {
			add("path:" + cp)
			continue
		}
		if symTokenPattern.MatchString(span) && !ignoredSymbols[strings.ToLower(span)] && !strings.HasPrefix(span, "--") {
			if strings.Contains(span, "/") {
				if cp, ok := cleanRelPathAnchor(span); ok {
					add("path:" + cp)
				}
			} else if !strings.HasPrefix(span, "v0.") && !strings.HasPrefix(span, "v1.") {
				addSymbol(span)
			}
		}
	}

	// 2. Relative paths with directory components.
	for _, m := range relPathPattern.FindAllStringSubmatch(text, -1) {
		if cp, ok := cleanRelPathAnchor(m[1]); ok {
			add("path:" + cp)
		}
	}

	// 3. Well-known bare filenames (README.md, go.mod, Makefile, foo.go, etc.).
	for _, m := range bareFilePattern.FindAllStringSubmatch(text, -1) {
		if cp, ok := cleanRelPathAnchor(m[1]); ok {
			add("path:" + cp)
		}
	}

	// 4. Error codes (E_*) and POSIX errnos.
	for _, m := range errCodePattern.FindAllStringSubmatch(text, -1) {
		add("error:" + m[1])
	}
	for _, m := range errnoPattern.FindAllStringSubmatch(text, -1) {
		add("error:" + m[1])
	}

	// 5. Exported CamelCase / PascalCase symbols, pkg.Func, and snake_case identifiers.
	for _, m := range pkgSymPattern.FindAllStringSubmatch(text, -1) {
		sym := m[1]
		if !strings.HasSuffix(sym, ".md") && !strings.HasSuffix(sym, ".go") && !strings.HasSuffix(sym, ".json") {
			addSymbol(sym)
		}
	}
	for _, m := range camelSymPattern.FindAllStringSubmatch(text, -1) {
		sym := m[1]
		if len(sym) >= 4 {
			addSymbol(sym)
		}
	}
	for _, m := range lowerCamelSymPattern.FindAllStringSubmatch(text, -1) {
		sym := m[1]
		if len(sym) >= 4 {
			addSymbol(sym)
		}
	}
	for _, m := range techAcronymPattern.FindAllStringSubmatch(text, -1) {
		sym := m[1]
		if !found["error:"+sym] && !errnoPattern.MatchString(sym) && !strings.HasPrefix(sym, "E_") {
			addSymbol(sym)
		}
	}
	for _, m := range snakeSymPattern.FindAllStringSubmatch(text, -1) {
		sym := m[1]
		if len(sym) >= 5 && !strings.HasPrefix(sym, "e_") {
			addSymbol(sym)
		}
	}

	out := make([]string, 0, len(found))
	for a := range found {
		out = append(out, a)
	}
	slices.Sort(out)
	return out
}

func isHighSignalAnchor(a string) bool {
	return strings.HasPrefix(a, "path:") ||
		strings.HasPrefix(a, "error:") ||
		strings.HasPrefix(a, "symbol:") ||
		strings.HasPrefix(a, "subject:") ||
		strings.HasPrefix(a, "concept:") ||
		strings.HasPrefix(a, "term:")
}

func anchorKindPriority(a string) int {
	switch {
	case strings.HasPrefix(a, "error:"):
		return 0
	case strings.HasPrefix(a, "path:"):
		return 1
	case strings.HasPrefix(a, "concept:"):
		return 2
	case strings.HasPrefix(a, "subject:"):
		return 3
	case strings.HasPrefix(a, "symbol:"):
		return 4
	case strings.HasPrefix(a, "term:"):
		return 5
	case strings.HasPrefix(a, "topic:"):
		return 6
	default:
		return 7
	}
}

func capAnchors(set map[string]bool, limit int) []string {
	if len(set) == 0 {
		return nil
	}
	out := make([]string, 0, len(set))
	for a := range set {
		out = append(out, a)
	}
	if limit > 0 && len(out) > limit {
		slices.SortFunc(out, func(a, b string) int {
			pa, pb := anchorKindPriority(a), anchorKindPriority(b)
			if pa != pb {
				return pa - pb
			}
			return strings.Compare(a, b)
		})
		out = out[:limit]
	}
	slices.Sort(out)
	return out
}

// ExtractEntryAnchors returns all deterministic hard + multilingual concept anchors for one entry.
func ExtractEntryAnchors(e EntryV4) []string {
	if e.Erased {
		return nil
	}
	set := map[string]bool{}
	for _, a := range ExtractTextAnchors(e.Title + "\n" + e.Body) {
		set[a] = true
	}
	for _, a := range ExtractConceptAnchors(e.Title, ConceptAnchorOptions{IncludeTitleTerms: true, MaxTerms: 16}) {
		set[a] = true
	}
	for _, a := range ExtractConceptAnchors(e.Body, ConceptAnchorOptions{IncludeBodyTerms: true, MaxTerms: 20}) {
		set[a] = true
	}
	if e.Topic != "" && e.Topic != "unsorted" && e.Topic != "observations" {
		set["topic:"+e.Topic] = true
	}
	for _, tag := range e.Tags {
		if tag != "" {
			set["tag:"+tag] = true
		}
	}
	for _, c := range e.Concepts {
		if c != "" {
			set["concept:"+c] = true
		}
	}
	for _, a := range e.Anchors {
		if a != "" {
			set[a] = true
		}
	}
	if e.SubjectKey != "" {
		set["subject:"+e.SubjectKey] = true
	}
	return capAnchors(set, maxAnchorsPerEntry)
}

// ExtractLawAnchors returns all deterministic hard + multilingual concept anchors for one standing law.
func ExtractLawAnchors(r StandingLaw) []string {
	set := map[string]bool{}
	for _, a := range ExtractTextAnchors(r.Text) {
		set[a] = true
	}
	for _, a := range ExtractConceptAnchors(r.Text, ConceptAnchorOptions{IncludeTitleTerms: true, MaxTerms: 20}) {
		set[a] = true
	}
	if r.Scope != "" && r.Scope != "core" {
		set["topic:"+r.Scope] = true
	}
	return capAnchors(set, maxAnchorsPerEntry)
}

// ExtractTurnAnchors returns bounded high-signal anchors for one session turn
// (capped at maxAnchorsPerTurn so verbose logs never bloat the anchor pool).
func ExtractTurnAnchors(t SessionTurn) []string {
	if t.Erased {
		return nil
	}
	set := map[string]bool{}
	// Bound free-text scan to the first 4 KiB per turn to prevent huge tool dumps
	// from exploding symbol extraction latency and noise.
	content := t.Content
	if len(content) > 4096 {
		content = LimitUTF8(content, 4096)
	}
	for _, a := range ExtractTextAnchors(t.Title + "\n" + t.Summary + "\n" + content) {
		set[a] = true
	}
	if t.Title != "" || t.Summary != "" {
		for _, a := range ExtractConceptAnchors(t.Title+"\n"+t.Summary, ConceptAnchorOptions{IncludeTitleTerms: true, MaxTerms: 6}) {
			set[a] = true
		}
	}
	conceptBody := content
	if len(conceptBody) > 1024 {
		conceptBody = LimitUTF8(conceptBody, 1024)
	}
	for _, a := range ExtractConceptAnchors(conceptBody, ConceptAnchorOptions{IncludeBodyTerms: true, MaxTerms: 6}) {
		set[a] = true
	}
	if t.Topic != "" && t.Topic != "unsorted" {
		set["topic:"+t.Topic] = true
	}
	for _, tag := range t.Tags {
		if tag != "" {
			set["tag:"+tag] = true
		}
	}
	return capAnchors(set, maxAnchorsPerTurn)
}

type worldIndexBuilder struct {
	nodes         []IndexedNode
	nodeAnchors   [][]string
	anchorSet     map[string]struct{}
	conceptDigest string
	stats         WorldIndexStats
}

func (b *worldIndexBuilder) addNode(node IndexedNode, anchors []string) {
	b.nodes = append(b.nodes, node)
	b.nodeAnchors = append(b.nodeAnchors, anchors)
	for _, a := range anchors {
		b.anchorSet[a] = struct{}{}
	}
}

func (b *worldIndexBuilder) finish(cfg ConfigV3, ledgerHead, lawsHead, sessionsDigest string, now time.Time) WorldIndex {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	// Prune degree-1 session-only term: anchors (they cannot bridge any two nodes
	// in graph diffusion, and unique session lexical queries are served by the
	// session_catalog inverted index). Keeps world_index.json compact (<10 MiB on 57k turns).
	type termCount struct {
		count      int
		nonSession bool
	}
	termMeta := map[string]termCount{}
	for nid, rawAnchors := range b.nodeAnchors {
		isSess := b.nodes[nid].Kind == NodeKindSession
		for _, a := range rawAnchors {
			if !strings.HasPrefix(a, "term:") {
				continue
			}
			tm := termMeta[a]
			tm.count++
			if !isSess {
				tm.nonSession = true
			}
			termMeta[a] = tm
		}
	}

	anchors := make([]string, 0, len(b.anchorSet))
	for a := range b.anchorSet {
		if strings.HasPrefix(a, "term:") {
			tm := termMeta[a]
			if !tm.nonSession && tm.count <= 1 {
				continue
			}
		}
		anchors = append(anchors, a)
	}
	slices.Sort(anchors)

	anchorID := make(map[string]int32, len(anchors))
	for i, a := range anchors {
		anchorID[a] = int32(i)
		b.stats.TotalAnchors++
		switch {
		case strings.HasPrefix(a, "path:"):
			b.stats.PathAnchors++
		case strings.HasPrefix(a, "error:"):
			b.stats.ErrorAnchors++
		case strings.HasPrefix(a, "symbol:"):
			b.stats.SymbolAnchors++
		case strings.HasPrefix(a, "term:"):
			b.stats.TermAnchors++
		case strings.HasPrefix(a, "topic:"):
			b.stats.TopicAnchors++
		case strings.HasPrefix(a, "tag:"):
			b.stats.TagAnchors++
		case strings.HasPrefix(a, "subject:"):
			b.stats.SubjectAnchors++
		}
	}

	anchorNodes := make([][]int32, len(anchors))
	nodeAnchors := make([][]int32, len(b.nodes))
	edges := 0

	for nid, rawAnchors := range b.nodeAnchors {
		if len(rawAnchors) == 0 {
			continue
		}
		ids := make([]int32, 0, len(rawAnchors))
		for _, a := range rawAnchors {
			aid, ok := anchorID[a]
			if !ok {
				continue
			}
			ids = append(ids, aid)
			anchorNodes[aid] = append(anchorNodes[aid], int32(nid))
		}
		if len(ids) == 0 {
			continue
		}
		slices.Sort(ids)
		ids = slices.Compact(ids)
		nodeAnchors[nid] = ids
		edges += len(ids)
	}
	for aid := range anchorNodes {
		if len(anchorNodes[aid]) > 1 {
			slices.Sort(anchorNodes[aid])
			anchorNodes[aid] = slices.Compact(anchorNodes[aid])
		}
	}

	b.stats.GraphEdges = edges
	b.stats.GraphNodes = len(b.nodes) + len(anchors)

	return WorldIndex{
		IndexVersion:   WorldIndexVersion,
		EntityID:       cfg.EntityID,
		LedgerHead:     ledgerHead,
		LawsHead:       lawsHead,
		SessionsDigest: sessionsDigest,
		ConceptDigest:  b.conceptDigest,
		BuiltAt:        now.UTC().Format(time.RFC3339Nano),
		Nodes:          b.nodes,
		Anchors:        anchors,
		AnchorNodes:    anchorNodes,
		NodeAnchors:    nodeAnchors,
		Stats:          b.stats,
	}
}

func multiSealEntryIDs(entries []EntryV4) map[string]bool {
	counts := make(map[string]int, len(entries))
	for _, e := range entries {
		if e.Erased {
			continue
		}
		counts[e.ID]++
	}
	multi := make(map[string]bool)
	for id, n := range counts {
		if n > 1 {
			multi[id] = true
		}
	}
	return multi
}

func entryNodeRef(e EntryV4, multiSeal map[string]bool) string {
	if multiSeal[e.ID] && e.Seal != "" {
		return e.ID + "#" + e.Seal
	}
	return e.ID
}

func (b *worldIndexBuilder) addEntriesAndLaws(cfg ConfigV3, entries []EntryV4, laws LawLedger) {
	fold := FoldEntriesV4(entries)
	cg := BuildConceptGraph(fold)
	b.conceptDigest = cg.Digest()
	amend := ApplyAmendmentsForConfig(cfg, fold.Canonical)
	multiSeal := multiSealEntryIDs(fold.Canonical)
	for _, r := range laws.Rules {
		b.stats.IndexedLaws++
		b.addNode(IndexedNode{Kind: NodeKindLaw, Ref: r.ID}, ExtractLawAnchors(r))
	}
	for _, e := range fold.Canonical {
		if e.Erased || e.Kind == "amend" {
			continue
		}
		b.stats.IndexedEntries++
		anchors := ExtractEntryAnchors(e)
		if ak := EffectiveSubjectKey(e, amend); ak != "" {
			sa := "subject:" + ak
			if !slices.Contains(anchors, sa) {
				anchors = append(anchors, sa)
			}
		}
		if cg.HasEdges() && len(e.Concepts) > 0 {
			for _, c := range e.Concepts {
				for _, edge := range cg.Neighbors(c) {
					a := "concept:" + edge.To
					if !slices.Contains(anchors, a) {
						anchors = append(anchors, a)
					}
				}
			}
		}
		b.addNode(IndexedNode{
			Kind:       NodeKindEntry,
			Ref:        entryNodeRef(e, multiSeal),
			Superseded: fold.SupersededSet[e.ID],
		}, anchors)
	}
}

// BuildWorldIndex deterministically constructs the compact world-index@3 from
// truth entries, standing laws, and local session records.
func BuildWorldIndex(cfg ConfigV3, entries []EntryV3, laws LawLedger, sessions []SessionFileRecord, now time.Time) WorldIndex {
	b := &worldIndexBuilder{
		anchorSet: map[string]struct{}{},
	}
	b.addEntriesAndLaws(cfg, entries, laws)
	for _, rec := range sessions {
		if len(rec.Parsed.Turns) == 0 {
			continue
		}
		b.stats.IndexedSessions++
		for _, t := range rec.Parsed.Turns {
			if t.Erased {
				continue
			}
			b.stats.IndexedTurns++
			b.addNode(IndexedNode{Kind: NodeKindSession, Ref: t.Ref()}, ExtractTurnAnchors(t))
		}
	}
	return b.finish(cfg, LedgerHead(entries), laws.Head, SessionsDigest(sessions), now)
}

// BuildWorldIndexFromCatalog constructs world-index@3 reusing pre-extracted
// per-turn anchors from the incremental session_catalog, avoiding full disk
// rescans of 50k+ session turns when only entries or laws changed.
func BuildWorldIndexFromCatalog(cfg ConfigV3, entries []EntryV3, laws LawLedger, cat *SessionCatalog, now time.Time) WorldIndex {
	b := &worldIndexBuilder{
		anchorSet: map[string]struct{}{},
	}
	b.addEntriesAndLaws(cfg, entries, laws)
	var sessDigest string
	if cat != nil {
		sessDigest = cat.SessionsDigest
		for _, se := range cat.Sessions {
			if se.TurnCount == 0 {
				continue
			}
			b.stats.IndexedSessions++
			erasedSet := make(map[int]bool, len(se.ErasedSeqs))
			for _, es := range se.ErasedSeqs {
				erasedSet[es] = true
			}
			turnMap := unpackTurnAnchors(se.TurnAnchors, cat.Anchors)
			for seq := 1; seq <= se.TurnCount; seq++ {
				if erasedSet[seq] {
					continue
				}
				b.stats.IndexedTurns++
				ref := fmt.Sprintf("session:%s#turn:%d", se.SessionID, seq)
				b.addNode(IndexedNode{Kind: NodeKindSession, Ref: ref}, turnMap[seq])
			}
		}
	} else {
		sessDigest = SessionsDigest(nil)
	}
	return b.finish(cfg, LedgerHead(entries), laws.Head, sessDigest, now)
}

func readCachedWorldIndex(h *store.Home) (WorldIndex, error) {
	if h.CachePath() == "" {
		return WorldIndex{}, os.ErrNotExist
	}
	binPath := filepath.Join(h.CachePath(), worldIndexBinFileName)
	var jSize, jMtime int64
	if jInfo, jErr := os.Lstat(filepath.Join(h.CachePath(), worldIndexFileName)); jErr == nil && jInfo.Mode().IsRegular() {
		jSize = jInfo.Size()
		jMtime = jInfo.ModTime().UnixNano()
	}
	if ff, ok := statFileFinger(binPath); ok {
		worldIdxMemMu.RLock()
		if hit, exists := worldIdxMem[binPath]; exists && hit.ff == ff && hit.jSize == jSize && hit.jMtime == jMtime {
			res := hit.idx
			worldIdxMemMu.RUnlock()
			return res, nil
		}
		worldIdxMemMu.RUnlock()
	}
	root, err := store.OpenDirPinned(h.CachePath())
	if err != nil {
		return WorldIndex{}, err
	}
	defer root.Close()
	if idx, err := readCachedWorldIndexBin(root); err == nil {
		if ff, ok := statFileFinger(binPath); ok {
			worldIdxMemMu.Lock()
			if len(worldIdxMem) >= 4 {
				clear(worldIdxMem)
			}
			worldIdxMem[binPath] = struct {
				ff     fileFinger
				jSize  int64
				jMtime int64
				idx    WorldIndex
			}{ff: ff, jSize: jSize, jMtime: jMtime, idx: idx}
			worldIdxMemMu.Unlock()
		}
		return idx, nil
	}
	raw, err := store.ReadRegularBounded(root, worldIndexFileName, maxWorldIndexBytes)
	if err != nil {
		return WorldIndex{}, err
	}
	var idx WorldIndex
	if err := json.Unmarshal(raw, &idx); err != nil {
		return WorldIndex{}, err
	}
	if !idx.ValidStructure() {
		return WorldIndex{}, errors.New("corrupt world index structure")
	}
	return idx, nil
}

// LoadOrBuildWorldIndex returns the cached world index if fresh against
// truth heads AND governance/erasure digest; otherwise it rebuilds in-memory
// deterministically without bare non-tx cache writes (B1/B2).
func worldIndexMatchesMultiSealNodes(idx WorldIndex, entries []EntryV4) bool {
	fold := FoldEntriesV4(entries)
	multiSeal := multiSealEntryIDs(fold.Canonical)
	if len(multiSeal) == 0 {
		return true
	}
	have := make(map[string]bool, len(idx.Nodes))
	for _, n := range idx.Nodes {
		if n.Kind == NodeKindEntry {
			have[n.Ref] = true
		}
	}
	for _, e := range fold.Canonical {
		if e.Erased || !multiSeal[e.ID] {
			continue
		}
		if !have[entryNodeRef(e, multiSeal)] {
			return false
		}
	}
	return true
}

func (s *Service) LoadOrBuildWorldIndex(
	h *store.Home,
	cfg ConfigV3,
	entries []EntryV3,
	laws LawLedger,
	sessions []SessionFileRecord,
	allowWriteCache bool,
) (WorldIndex, bool, error) {
	if hasPurgeInProgressMarker(h) {
		return WorldIndex{}, false, fail(ErrPurgeIncomplete, "unfinished purge in progress; complete purge recovery before reading or re-indexing")
	}
	wantLedger := LedgerHead(entries)
	wantLaws := laws.Head
	wantSessions := SessionsDigest(sessions)
	wantGov, govErr := indexGovDigestStrict(h, cfg)
	if govErr != nil {
		return WorldIndex{}, false, fmt.Errorf("read governance/erasure digest: %w", govErr)
	}

	if hdr, okHdr := peekCachedWorldIndexBinHeader(h); !okHdr || (hdr.IndexVersion == WorldIndexVersion &&
		hdr.EntityID == cfg.EntityID &&
		hdr.LedgerHead == wantLedger &&
		hdr.LawsHead == wantLaws &&
		hdr.SessionsDigest == wantSessions &&
		hdr.GovDigest != "" && hdr.GovDigest == wantGov) {
		if cached, err := readCachedWorldIndex(h); err == nil {
			if cached.IndexVersion == WorldIndexVersion &&
				cached.EntityID == cfg.EntityID &&
				cached.LedgerHead == wantLedger &&
				cached.LawsHead == wantLaws &&
				cached.SessionsDigest == wantSessions &&
				cached.GovDigest != "" && cached.GovDigest == wantGov &&
				worldIndexMatchesMultiSealNodes(cached, entries) &&
				cached.ConceptDigest == BuildConceptGraph(FoldEntriesV4(entries)).Digest() {
				return cached, false, nil
			}
		}
	}

	idx := BuildWorldIndex(cfg, entries, laws, sessions, s.now())
	idx.GovDigest = wantGov
	return idx, true, nil
}

// LoadOrBuildWorldIndexFromCatalog uses the incremental SessionCatalog so warm
// lookups perform zero session JSONL disk reads and incremental updates after a
// new entry/law take sub-second time even with 50k+ historical turns.
// Never performs bare non-tx disk writes (B1) or ignores governance errors (B2).
func (s *Service) LoadOrBuildWorldIndexFromCatalog(
	h *store.Home,
	cfg ConfigV3,
	entries []EntryV3,
	laws LawLedger,
	cat *SessionCatalog,
	allowWriteCache bool,
) (WorldIndex, bool, error) {
	if hasPurgeInProgressMarker(h) {
		return WorldIndex{}, false, fail(ErrPurgeIncomplete, "unfinished purge in progress; complete purge recovery before reading or re-indexing")
	}
	wantLedger := LedgerHead(entries)
	wantLaws := laws.Head
	wantSessions := SessionsDigest(nil)
	if cat != nil {
		wantSessions = cat.SessionsDigest
	}
	wantGov, govErr := indexGovDigestStrict(h, cfg)
	if govErr != nil {
		return WorldIndex{}, false, fmt.Errorf("read governance/erasure digest: %w", govErr)
	}

	if hdr, okHdr := peekCachedWorldIndexBinHeader(h); !okHdr || (hdr.IndexVersion == WorldIndexVersion &&
		hdr.EntityID == cfg.EntityID &&
		hdr.LedgerHead == wantLedger &&
		hdr.LawsHead == wantLaws &&
		hdr.SessionsDigest == wantSessions &&
		hdr.GovDigest != "" && hdr.GovDigest == wantGov) {
		if cached, err := readCachedWorldIndex(h); err == nil {
			if cached.IndexVersion == WorldIndexVersion &&
				cached.EntityID == cfg.EntityID &&
				cached.LedgerHead == wantLedger &&
				cached.LawsHead == wantLaws &&
				cached.SessionsDigest == wantSessions &&
				cached.GovDigest != "" && cached.GovDigest == wantGov &&
				worldIndexMatchesMultiSealNodes(cached, entries) &&
				cached.ConceptDigest == BuildConceptGraph(FoldEntriesV4(entries)).Digest() {
				return cached, false, nil
			}
		}
	}

	telFallbackRebuilds.Add(1)
	idx := BuildWorldIndexFromCatalog(cfg, entries, laws, cat, s.now())
	idx.GovDigest = wantGov
	return idx, true, nil
}

// loadOrBuildWorldIndexFast resolves a snapshot-equivalent WorldIndex and SessionCatalog
// strictly honoring Read-Purity (zero disk writes when allowWriteCache is false) and
// governance/erasure digest alignment (B2/I1):
//  1. Warm compacted fast path: session_meta.json + world_index.bin match exact heads & GovDigest.
//  2. Delta-covered fast path: verified index_manifest.json + zero-plaintext index-delta-*.bin
//     applied in-memory onto cached session_catalog.json (0 unrelated JSONL reads).
//  3. Incremental catalog fallback (never swallowing session read errors).
func (s *Service) loadOrBuildWorldIndexFast(
	h *store.Home,
	cfg ConfigV3,
	entries []EntryV3,
	laws LawLedger,
	allowWriteCache bool,
) (WorldIndex, bool, *SessionCatalog, error) {
	wantLedger := LedgerHead(entries)
	wantLaws := laws.Head
	wantGov, govErr := indexGovDigestStrict(h, cfg)
	if govErr != nil {
		return WorldIndex{}, false, nil, fmt.Errorf("read governance/erasure digest: %w", govErr)
	}

	if hasPurgeInProgressMarker(h) {
		return WorldIndex{}, false, nil, fail(ErrPurgeIncomplete, "unfinished purge in progress; complete purge recovery before reading or re-indexing")
	}

	if metaCat, ok := loadSessionMetaIfFresh(h, cfg); ok {
		// 1. Warm compacted hit (zero JSONL reads, zero catalog parse).
		// Peek <=4 KiB header prefix first so delta-ahead states never decode a stale 15 MiB world_index.bin.
		if hdr, okHdr := peekCachedWorldIndexBinHeader(h); !okHdr || (hdr.IndexVersion == WorldIndexVersion &&
			hdr.EntityID == cfg.EntityID &&
			hdr.LedgerHead == wantLedger &&
			hdr.LawsHead == wantLaws &&
			hdr.SessionsDigest == metaCat.SessionsDigest &&
			hdr.GovDigest != "" && hdr.GovDigest == wantGov) {
			if cached, err := readCachedWorldIndex(h); err == nil &&
				cached.IndexVersion == WorldIndexVersion &&
				cached.EntityID == cfg.EntityID &&
				cached.LedgerHead == wantLedger &&
				cached.LawsHead == wantLaws &&
				cached.SessionsDigest == metaCat.SessionsDigest &&
				cached.GovDigest != "" && cached.GovDigest == wantGov &&
				worldIndexMatchesMultiSealNodes(cached, entries) &&
				cached.ConceptDigest == BuildConceptGraph(FoldEntriesV4(entries)).Digest() {
				return cached, false, metaCat, nil
			}
		}
		// 2. Verified manifest + bounded delta segments covering the exact current heads & GovDigest.
		if m, deltas, reasons := verifyManifestAndLoadDeltas(h, cfg, wantLedger, wantLaws, metaCat.SessionsDigest); m != nil && len(reasons) == 0 {
			wantSessGov, sgErr := sessionGovDigestStrict(h, cfg)
			if baseCat, cErr := readCachedSessionCatalog(h); cErr == nil &&
				baseCat.validStructure() &&
				baseCat.CatalogVersion == SessionCatalogVersion &&
				baseCat.EntityID == cfg.EntityID &&
				baseCat.SessionsDigest == m.BaseSessionsDigest &&
				(sgErr == nil && baseCat.GovDigest != "" && baseCat.GovDigest == wantSessGov) {
				mergedCat := applySessionDeltasToCatalog(h, cfg, baseCat, deltas)
				if mergedCat != nil && mergedCat.SessionsDigest == metaCat.SessionsDigest {
					telDeltaHits.Add(1)
					idx := BuildWorldIndexFromCatalog(cfg, entries, laws, mergedCat, s.now())
					idx.GovDigest = wantGov
					return idx, false, mergedCat, nil
				}
			}
		}
	}

	// 3. Incremental catalog fallback (self-heals disposable caches under PrivateRoot/local/ when permitted).
	cat, catErr := s.LoadOrBuildSessionCatalog(h, cfg, allowWriteCache)
	if catErr != nil {
		sessions, sErr := EnumerateSessionFilesWithOptions(h.SessionsRoot(), cfg, sessionVerifyOptsForConfig(h, cfg))
		if sErr != nil {
			return WorldIndex{}, false, nil, catErr
		}
		wantSessGov, _ := sessionGovDigestStrict(h, cfg)
		var bErr error
		cat, bErr = buildSessionCatalogFromRecordsStrict(h, cfg, sessions, wantSessGov, s.now())
		if bErr != nil {
			return WorldIndex{}, false, nil, bErr
		}
		trySelfHealDerivedCache(h, cfg, allowWriteCache, func(writeFn func(string, []byte) error) error {
			return writeCachedSessionCatalogWithWriter(h.CachePath(), cat, writeFn)
		})
	}
	idx, rebuilt, err := s.LoadOrBuildWorldIndexFromCatalog(h, cfg, entries, laws, cat, false)
	if err == nil && rebuilt && allowWriteCache {
		// Atomically self-heal world_index.json, world_index.bin, and index_manifest.json
		// under PrivateRoot/local/ without touching any truth-layer files.
		trySelfHealDerivedCache(h, cfg, allowWriteCache, func(writeFn func(string, []byte) error) error {
			if wErr := writeCachedWorldIndexWithWriter(h.CachePath(), idx, writeFn); wErr != nil {
				return wErr
			}
			manifest := IndexManifest{
				Format:                  indexManifestVersion,
				IndexVersion:            WorldIndexVersion,
				EntityID:                cfg.EntityID,
				WorktreeKey:             worktreeKeyForHome(h),
				GovDigest:               wantGov,
				BaseLedgerHead:          idx.LedgerHead,
				BaseLawsHead:            idx.LawsHead,
				BaseSessionsDigest:      idx.SessionsDigest,
				BaseBuiltAt:             idx.BuiltAt,
				EffectiveLedgerHead:     idx.LedgerHead,
				EffectiveLawsHead:       idx.LawsHead,
				EffectiveSessionsDigest: idx.SessionsDigest,
				Stats:                   idx.Stats,
				UpdatedAt:               s.now().UTC().Format(time.RFC3339Nano),
			}
			return writeIndexManifestWithWriter(manifest, writeFn)
		})
	}
	return idx, rebuilt, cat, err
}

func (s *Service) rebuildRecallAfterCompact(h *store.Home, cfg ConfigV3, idx WorldIndex) error {
	if RecallV1Dir(h) == "" {
		return nil
	}
	if idx.Stats.IndexedSessions >= 256 || idx.Stats.IndexedEntries >= 1000 {
		runtime.GC()
		debug.FreeOSMemory()
	}
	_, err := s.BuildRecallIndex(context.Background(), h, cfg)
	if err == nil {
		return nil
	}
	code := ErrorPayload(err).Code
	if code == ErrSnapshotDrift {
		// A concurrent purge committed between compactIndexLocked and BuildRecallIndex;
		// retry once against the post-purge snapshot.
		_, err = s.BuildRecallIndex(context.Background(), h, cfg)
		if err == nil || ErrorPayload(err).Code == ErrSnapshotDrift || ErrorPayload(err).Code == ErrPurgeIncomplete {
			return nil
		}
		return err
	}
	if code == ErrPurgeIncomplete {
		// compactIndexLocked already verified no pre-existing crash marker under h.Update,
		// so ErrPurgeIncomplete here means a concurrent Purge started after compact and
		// owns the post-purge recall-v1 rebuild.
		return nil
	}
	return err
}

// RebuildWorldIndex acquires the ledger write lock (h.Update) and rebuilds both
// the session catalog and world index under an active fenced transaction (B1).
func (s *Service) RebuildWorldIndex(h *store.Home, cfg ConfigV3) (WorldIndex, error) {
	idx, err := s.compactIndexLocked(context.Background(), h, cfg, false)
	if err == nil {
		err = s.rebuildRecallAfterCompact(h, cfg, idx)
	}
	return idx, err
}

// RebuildWorldIndexFromTruth acquires the ledger write lock (h.Update), bypasses
// any stale or corrupt derived catalog, and rebuilds from raw verified truth (B1).
func (s *Service) RebuildWorldIndexFromTruth(h *store.Home, cfg ConfigV3) (WorldIndex, error) {
	idx, err := s.compactIndexLocked(context.Background(), h, cfg, true)
	if err == nil {
		err = s.rebuildRecallAfterCompact(h, cfg, idx)
	}
	return idx, err
}

func readCachedWorldIndexHeader(h *store.Home) (WorldIndex, error) {
	if h.CachePath() == "" {
		return WorldIndex{}, os.ErrNotExist
	}
	root, err := store.OpenDirPinned(h.CachePath())
	if err != nil {
		return WorldIndex{}, err
	}
	defer root.Close()
	if idx, err := readCachedWorldIndexBinHeader(root); err == nil {
		return idx, nil
	}
	raw, err := store.ReadRegularBounded(root, worldIndexFileName, maxWorldIndexBytes)
	if err != nil {
		return WorldIndex{}, err
	}
	var idx WorldIndex
	if err := json.Unmarshal(raw, &idx); err != nil {
		return WorldIndex{}, err
	}
	if !idx.ValidStructure() {
		return WorldIndex{}, errors.New("corrupt world index structure")
	}
	return idx, nil
}

// InspectWorldIndex reads derived index metadata strictly read-only for status.
// Per Round 1.5 ruling: Stale reflects effective persisted index coverage (base +
// verified delta segments). If manifest+deltas verify 100% against current heads,
// worktree identity, and governance/erasure digest, Stale=false while BaseStale,
// DeltaSegments, CompactionNeeded, and StaleReasons expose granular health.
func InspectWorldIndex(h *store.Home, cfg ConfigV3, ledgerHead, lawsHead, sessionsDigest string) WorldIndexMeta {
	meta := WorldIndexMeta{
		CurrentVersion: WorldIndexVersion,
		StaleReasons:   []string{},
	}
	if hasPurgeInProgressMarker(h) {
		meta.Stale = true
		meta.BaseStale = true
		meta.StaleReasons = []string{"purge_incomplete"}
		return meta
	}
	cached, baseErr := readCachedWorldIndexHeader(h)
	if baseErr != nil {
		meta.Stale = true
		meta.BaseStale = true
		meta.StaleReasons = []string{"index_missing"}
		return meta
	}
	meta.Present = true
	meta.IndexVersion = cached.IndexVersion
	meta.Stats = cached.Stats

	baseReasons := []string{}
	if cached.IndexVersion != WorldIndexVersion {
		baseReasons = append(baseReasons, "index_version_mismatch")
	}
	if cached.EntityID != cfg.EntityID {
		baseReasons = append(baseReasons, "entity_id_mismatch")
	}
	if cached.LedgerHead != ledgerHead {
		baseReasons = append(baseReasons, "ledger_head_mismatch")
	}
	if cached.LawsHead != lawsHead {
		baseReasons = append(baseReasons, "laws_head_mismatch")
	}
	if cached.SessionsDigest != sessionsDigest {
		baseReasons = append(baseReasons, "sessions_digest_mismatch")
	}
	wantGov, govErr := indexGovDigestStrict(h, cfg)
	if govErr != nil {
		baseReasons = append(baseReasons, "gov_digest_unreadable")
	} else if cached.GovDigest == "" || cached.GovDigest != wantGov {
		baseReasons = append(baseReasons, "governance_or_erasure_changed")
	}
	meta.BaseStale = len(baseReasons) > 0

	// Check manifest + immutable delta segments using the exact same recoverable-coverage verifier as reads (I1).
	m, _, mReasons := verifyManifestAndLoadDeltas(h, cfg, ledgerHead, lawsHead, sessionsDigest)
	if m != nil {
		meta.DeltaSegments = len(m.DeltaSegments)
		meta.CompactionNeeded = m.CompactionNeeded
		if len(mReasons) == 0 {
			meta.Stats = m.Stats
			meta.Stale = false
			meta.StaleReasons = []string{}
			return meta
		}
		meta.Stale = true
		meta.StaleReasons = mReasons
		return meta
	}

	// Legacy index without manifest (or corrupt manifest): report explicit reason.
	if len(mReasons) > 0 && mReasons[0] == "manifest_corrupt" {
		meta.Stale = true
		meta.StaleReasons = append([]string{"manifest_corrupt"}, baseReasons...)
		return meta
	}
	meta.Stale = meta.BaseStale
	if len(baseReasons) > 0 {
		meta.StaleReasons = baseReasons
	}
	return meta
}
