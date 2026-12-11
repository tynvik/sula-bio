package bio

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/tynvik/sula-bio/internal/store"
)

const (
	// WorldIndexVersion is bumped whenever the derived index schema or anchor
	// extraction logic upgrades; older cached indexes are rebuilt automatically.
	WorldIndexVersion  = "sula-bio/world-index@3"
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
	BuiltAt        string          `json:"built_at"`
	Nodes          []IndexedNode   `json:"nodes"`
	Anchors        []string        `json:"anchors"`
	AnchorNodes    [][]int32       `json:"anchor_nodes"`
	NodeAnchors    [][]int32       `json:"node_anchors"`
	Stats          WorldIndexStats `json:"stats"`
}

// ValidStructure verifies internal array length alignment of a deserialized WorldIndex.
func (idx WorldIndex) ValidStructure() bool {
	return len(idx.Anchors) == len(idx.AnchorNodes) && len(idx.Nodes) == len(idx.NodeAnchors)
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
	Present        bool            `json:"present"`
	IndexVersion   string          `json:"index_version,omitempty"`
	CurrentVersion string          `json:"current_version"`
	Stale          bool            `json:"stale"`
	Stats          WorldIndexStats `json:"stats"`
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
		BuiltAt:        now.UTC().Format(time.RFC3339Nano),
		Nodes:          b.nodes,
		Anchors:        anchors,
		AnchorNodes:    anchorNodes,
		NodeAnchors:    nodeAnchors,
		Stats:          b.stats,
	}
}

func (b *worldIndexBuilder) addEntriesAndLaws(entries []EntryV4, laws LawLedger) {
	fold := FoldEntriesV4(entries)
	aliases := ExtractConceptAliases(entries)
	for _, r := range laws.Rules {
		b.stats.IndexedLaws++
		b.addNode(IndexedNode{Kind: NodeKindLaw, Ref: r.ID}, ExtractLawAnchors(r))
	}
	for _, e := range fold.Canonical {
		if e.Erased {
			continue
		}
		b.stats.IndexedEntries++
		anchors := ExtractEntryAnchors(e)
		if len(aliases) > 0 && len(e.Concepts) > 0 {
			for _, c := range e.Concepts {
				if canon, ok := aliases[strings.ToLower(c)]; ok {
					a := "concept:" + canon
					if !slices.Contains(anchors, a) {
						anchors = append(anchors, a)
					}
				}
			}
		}
		b.addNode(IndexedNode{
			Kind:       NodeKindEntry,
			Ref:        e.ID,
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
	b.addEntriesAndLaws(entries, laws)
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
	b.addEntriesAndLaws(entries, laws)
	var sessDigest string
	if cat != nil {
		sessDigest = cat.SessionsDigest
		for _, se := range cat.Sessions {
			if se.TurnCount == 0 {
				continue
			}
			b.stats.IndexedSessions++
			turnMap := unpackTurnAnchors(se.TurnAnchors, cat.Anchors)
			for seq := 1; seq <= se.TurnCount; seq++ {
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
	root, err := store.OpenDirPinned(h.CachePath())
	if err != nil {
		return WorldIndex{}, err
	}
	defer root.Close()
	if idx, err := readCachedWorldIndexBin(root); err == nil {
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

func writeCachedWorldIndex(h *store.Home, idx WorldIndex) error {
	if h.CachePath() == "" {
		return errors.New("cache path unavailable")
	}
	data, err := json.Marshal(idx)
	if err != nil {
		return err
	}
	if len(data) > maxWorldIndexBytes {
		return fail("E_BUDGET", fmt.Sprintf("world index size %d bytes exceeds limit %d bytes", len(data), maxWorldIndexBytes))
	}
	if err := h.WriteCacheFile(worldIndexFileName, data); err != nil {
		return err
	}
	writeCachedWorldIndexBin(h, idx)
	return nil
}

// LoadOrBuildWorldIndex returns an up-to-date WorldIndex. If the cached index
// is absent, has an older index_version, or differs from the current heads, it
// rebuilds deterministically from truth. When allowWriteCache is false (strict
// readonly mode or Tier B), it NEVER writes to disk.
func (s *Service) LoadOrBuildWorldIndex(
	h *store.Home,
	cfg ConfigV3,
	entries []EntryV3,
	laws LawLedger,
	sessions []SessionFileRecord,
	allowWriteCache bool,
) (WorldIndex, bool, error) {
	wantLedger := LedgerHead(entries)
	wantLaws := laws.Head
	wantSessions := SessionsDigest(sessions)

	if cached, err := readCachedWorldIndex(h); err == nil {
		if cached.IndexVersion == WorldIndexVersion &&
			cached.EntityID == cfg.EntityID &&
			cached.LedgerHead == wantLedger &&
			cached.LawsHead == wantLaws &&
			cached.SessionsDigest == wantSessions {
			return cached, false, nil
		}
	}

	idx := BuildWorldIndex(cfg, entries, laws, sessions, s.now())
	if allowWriteCache && cfg.FormatAccess.CanWrite() && h.CachePath() != "" && h.PotentiallyWritable() && cfg.RoleKind != "backup_readonly" {
		_ = writeCachedWorldIndex(h, idx)
	}
	return idx, true, nil
}

// LoadOrBuildWorldIndexFromCatalog uses the incremental SessionCatalog so warm
// lookups perform zero session JSONL disk reads and incremental updates after a
// new entry/law take sub-second time even with 50k+ historical turns.
func (s *Service) LoadOrBuildWorldIndexFromCatalog(
	h *store.Home,
	cfg ConfigV3,
	entries []EntryV3,
	laws LawLedger,
	cat *SessionCatalog,
	allowWriteCache bool,
) (WorldIndex, bool, error) {
	wantLedger := LedgerHead(entries)
	wantLaws := laws.Head
	wantSessions := SessionsDigest(nil)
	if cat != nil {
		wantSessions = cat.SessionsDigest
	}

	if cached, err := readCachedWorldIndex(h); err == nil {
		if cached.IndexVersion == WorldIndexVersion &&
			cached.EntityID == cfg.EntityID &&
			cached.LedgerHead == wantLedger &&
			cached.LawsHead == wantLaws &&
			cached.SessionsDigest == wantSessions {
			return cached, false, nil
		}
	}

	idx := BuildWorldIndexFromCatalog(cfg, entries, laws, cat, s.now())
	if allowWriteCache && cfg.FormatAccess.CanWrite() && h.CachePath() != "" && h.PotentiallyWritable() && cfg.RoleKind != "backup_readonly" {
		_ = writeCachedWorldIndex(h, idx)
	}
	return idx, true, nil
}

// loadOrBuildWorldIndexFast tries the lightweight session_meta.json + world_index.bin
// fast path first, avoiding parsing session_catalog.json completely on warm reads.
// On cache miss or staleness, it falls back seamlessly to LoadOrBuildSessionCatalog.
func (s *Service) loadOrBuildWorldIndexFast(
	h *store.Home,
	cfg ConfigV3,
	entries []EntryV3,
	laws LawLedger,
	allowWriteCache bool,
) (WorldIndex, bool, *SessionCatalog, error) {
	if metaCat, ok := loadSessionMetaIfFresh(h, cfg); ok {
		wantLedger := LedgerHead(entries)
		wantLaws := laws.Head
		if cached, err := readCachedWorldIndex(h); err == nil &&
			cached.IndexVersion == WorldIndexVersion &&
			cached.EntityID == cfg.EntityID &&
			cached.LedgerHead == wantLedger &&
			cached.LawsHead == wantLaws &&
			cached.SessionsDigest == metaCat.SessionsDigest {
			return cached, false, metaCat, nil
		}
	}
	cat, _ := s.LoadOrBuildSessionCatalog(h, cfg, allowWriteCache)
	idx, rebuilt, err := s.LoadOrBuildWorldIndexFromCatalog(h, cfg, entries, laws, cat, allowWriteCache)
	return idx, rebuilt, cat, err
}

// RebuildWorldIndex unconditionally rebuilds both the incremental session
// catalog and the derived world index from truth and atomically writes them
// into <LocalCacheDir>/ (0600).
func (s *Service) RebuildWorldIndex(h *store.Home, cfg ConfigV3) (WorldIndex, error) {
	if err := CheckFormatWrite(cfg.FormatAccess); err != nil {
		return WorldIndex{}, err
	}
	entries, err := EnumerateEntries(h.Root(), cfg)
	if err != nil {
		return WorldIndex{}, err
	}
	laws, err := ReadLawsTolerant(h, cfg)
	if err != nil && laws.Head == "" {
		return WorldIndex{}, err
	}
	writable := cfg.FormatAccess.CanWrite() && h.CachePath() != "" && h.PotentiallyWritable() && cfg.RoleKind != "backup_readonly"
	cat, _ := s.LoadOrBuildSessionCatalog(h, cfg, writable)
	idx := BuildWorldIndexFromCatalog(cfg, entries, laws, cat, s.now())
	if writable {
		if err := writeCachedWorldIndex(h, idx); err != nil {
			return idx, err
		}
	}
	return idx, nil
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
func InspectWorldIndex(h *store.Home, cfg ConfigV3, ledgerHead, lawsHead, sessionsDigest string) WorldIndexMeta {
	meta := WorldIndexMeta{CurrentVersion: WorldIndexVersion}
	cached, err := readCachedWorldIndexHeader(h)
	if err != nil {
		meta.Stale = true
		return meta
	}
	meta.Present = true
	meta.IndexVersion = cached.IndexVersion
	meta.Stats = cached.Stats
	meta.Stale = cached.IndexVersion != WorldIndexVersion ||
		cached.EntityID != cfg.EntityID ||
		cached.LedgerHead != ledgerHead ||
		cached.LawsHead != lawsHead ||
		cached.SessionsDigest != sessionsDigest
	return meta
}
