package capture

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/tynvik/sula-bio/internal/bio"
	"github.com/tynvik/sula-bio/internal/redact"
	"github.com/tynvik/sula-bio/internal/safeexec"
	"github.com/tynvik/sula-bio/internal/store"
)

// AdapterDescriptor is the declarative sula-bio/adapter@1 schema (SPEC-1.0 §7.3).
type AdapterDescriptor struct {
	Format                 string            `json:"format"`
	Name                   string            `json:"name"`
	Client                 string            `json:"client"`
	Description            string            `json:"description,omitempty"`
	Disabled               bool              `json:"disabled,omitempty"`
	FileFormat             string            `json:"file_format"`               // "jsonl" | "json"
	RecordsPointer         string            `json:"records_pointer,omitempty"` // for file_format=="json"
	Paths                  []string          `json:"paths"`
	PreferSiblings         map[string]string `json:"prefer_siblings,omitempty"`           // basename -> preferred sibling basename in same dir
	ConversationIDFromPath string            `json:"conversation_id_from_path,omitempty"` // "parent:<N>" | "basename" | "regex:<re>" | path template with {conversation_id}
	RetentionDays          int               `json:"retention_days,omitempty"`
	Requires               []string          `json:"requires,omitempty"`
	ContextSelectors       []ContextSelector `json:"context_selectors,omitempty"`
	MetadataSidecar        *SidecarSpec      `json:"metadata_sidecar,omitempty"`
	RootFields             *AdapterFieldMap  `json:"root_fields,omitempty"`
	TurnSelector           *TurnSelector     `json:"turn_selector,omitempty"`
	Fields                 AdapterFieldMap   `json:"fields"`
	Builtin                bool              `json:"-"`
	SourcePath             string            `json:"-"`
	Digest                 string            `json:"-"`
}

// ContextSelector extracts conversation-level metadata (cwd, workspace_uris,
// session_id, model, title) from header/meta JSONL lines.
type ContextSelector struct {
	FieldEquals    map[string]string `json:"field_equals,omitempty"`
	FieldExists    []string          `json:"field_exists,omitempty"`
	ConversationID []string          `json:"conversation_id,omitempty"`
	CWD            []string          `json:"cwd,omitempty"`
	WorkspaceFrom  []string          `json:"workspace_from,omitempty"`
	FileURIsFrom   []string          `json:"file_uris_from,omitempty"`
	Model          []string          `json:"model,omitempty"`
	Title          []string          `json:"title,omitempty"`
}

// SidecarSpec locates an optional JSON metadata file adjacent to a transcript.
type SidecarSpec struct {
	RelativePaths  []string `json:"relative_paths,omitempty"`
	ConversationID []string `json:"conversation_id,omitempty"`
	CWD            []string `json:"cwd,omitempty"`
	WorkspaceFrom  []string `json:"workspace_from,omitempty"`
	Title          []string `json:"title,omitempty"`
}

// TurnSelector filters which objects become turns and maps vendor role names.
type TurnSelector struct {
	FieldEquals    map[string]string   `json:"field_equals,omitempty"`
	FieldIn        map[string][]string `json:"field_in,omitempty"`
	ExcludeFieldIn map[string][]string `json:"exclude_field_in,omitempty"`
	SkipIfTrue     []string            `json:"skip_if_true,omitempty"`
	RoleMap        map[string]string   `json:"role_map,omitempty"`
}

// AdapterFieldMap lists JSON Pointer expressions for extracting turn fields.
type AdapterFieldMap struct {
	Client           []string `json:"client,omitempty"`
	ConversationID   []string `json:"conversation_id,omitempty"`
	TurnIndex        []string `json:"turn_index,omitempty"`
	Role             []string `json:"role,omitempty"`
	Content          []string `json:"content,omitempty"`
	TS               []string `json:"ts,omitempty"`
	Completeness     []string `json:"completeness,omitempty"`
	Model            []string `json:"model,omitempty"`
	CWD              []string `json:"cwd,omitempty"`
	WorkspaceFrom    []string `json:"workspace_from,omitempty"`
	PathsTouchedFrom []string `json:"paths_touched_from,omitempty"`
	FileURIsFrom     []string `json:"file_uris_from,omitempty"`
	ToolCallsFrom    []string `json:"tool_calls_from,omitempty"`
	EnvEntity        []string `json:"env_entity,omitempty"`
	Title            []string `json:"title,omitempty"`
	Topic            []string `json:"topic,omitempty"`
	Summary          []string `json:"summary,omitempty"`
	Actor            []string `json:"actor,omitempty"`
	ActorRole        []string `json:"actor_role,omitempty"`
	Harness          []string `json:"harness,omitempty"`
	Scope            []string `json:"scope,omitempty"`
	TurnID           []string `json:"turn_id,omitempty"`
}

const (
	maxJSONLLineBytes = 16 << 20 // 16 MiB strict per-line cap for JSONL transcripts
	maxWholeJSONBytes = 64 << 20 // 64 MiB cap for whole-JSON transcripts
	maxSidecarBytes   = 4 << 20  // 4 MiB cap for metadata sidecars
)

var adapterNameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)

func isValidAdapterName(name string) bool {
	return adapterNameRe.MatchString(name) && !strings.Contains(name, "..")
}

func validateSidecarRelPath(rel string) error {
	if strings.TrimSpace(rel) == "" || strings.ContainsRune(rel, 0) {
		return &bio.Error{Code: bio.ErrInvalidRequest, Message: "metadata_sidecar relative_path must be non-empty"}
	}
	if filepath.IsAbs(rel) || store.HasWindowsDrivePrefix(rel) || strings.HasPrefix(rel, "/") || strings.HasPrefix(rel, "\\") {
		return &bio.Error{Code: bio.ErrInvalidRequest, Message: fmt.Sprintf("metadata_sidecar relative_path %q must be relative", rel)}
	}
	slashed := strings.ReplaceAll(rel, "\\", "/")
	cleaned := path.Clean(slashed)
	if cleaned == "." || cleaned == "" || strings.HasPrefix(cleaned, "/") {
		return &bio.Error{Code: bio.ErrInvalidRequest, Message: fmt.Sprintf("invalid metadata_sidecar relative_path %q", rel)}
	}
	segs := strings.Split(cleaned, "/")
	upCount := 0
	for i, s := range segs {
		if s == ".." {
			if i != upCount {
				return &bio.Error{Code: bio.ErrInvalidRequest, Message: fmt.Sprintf("invalid metadata_sidecar relative_path %q", rel)}
			}
			upCount++
		}
	}
	// Built-in adapters walk at most two levels up (parent / grandparent, e.g. ../../metadata.json).
	if upCount > 2 || upCount == len(segs) {
		return &bio.Error{Code: bio.ErrInvalidRequest, Message: fmt.Sprintf("metadata_sidecar relative_path %q escapes beyond grandparent directory", rel)}
	}
	return nil
}

// ParseAdapterDescriptor validates a declarative sula-bio/adapter@1 JSON file.
func ParseAdapterDescriptor(raw []byte) (AdapterDescriptor, error) {
	var d AdapterDescriptor
	if err := json.Unmarshal(raw, &d); err != nil {
		return AdapterDescriptor{}, &bio.Error{Code: bio.ErrInvalidRequest, Message: "invalid adapter JSON: " + err.Error()}
	}
	if d.Format != AdapterV1Format {
		return AdapterDescriptor{}, &bio.Error{Code: bio.ErrInvalidRequest, Message: fmt.Sprintf("unsupported adapter format %q (expected %s)", d.Format, AdapterV1Format)}
	}
	if strings.TrimSpace(d.Name) == "" {
		return AdapterDescriptor{}, &bio.Error{Code: bio.ErrInvalidRequest, Message: "adapter name is required"}
	}
	if !isValidAdapterName(d.Name) {
		return AdapterDescriptor{}, &bio.Error{Code: bio.ErrInvalidRequest, Message: fmt.Sprintf("invalid adapter name %q (must match ^[a-z0-9][a-z0-9._-]{0,63}$ without ..)", d.Name)}
	}
	if strings.TrimSpace(d.Client) == "" {
		d.Client = d.Name
	}
	if d.FileFormat == "" {
		d.FileFormat = "jsonl"
	}
	if d.FileFormat != "jsonl" && d.FileFormat != "json" {
		return AdapterDescriptor{}, &bio.Error{Code: bio.ErrInvalidRequest, Message: fmt.Sprintf("unsupported adapter file_format %q", d.FileFormat)}
	}
	if err := validateConvIDFromPath(d.ConversationIDFromPath); err != nil {
		return AdapterDescriptor{}, err
	}
	if d.MetadataSidecar != nil {
		for _, rel := range d.MetadataSidecar.RelativePaths {
			if err := validateSidecarRelPath(rel); err != nil {
				return AdapterDescriptor{}, err
			}
		}
	}
	return d, nil
}

func validateConvIDFromPath(spec string) error {
	spec = strings.TrimSpace(spec)
	if spec == "" || spec == "basename" {
		return nil
	}
	if strings.HasPrefix(spec, "parent:") {
		n, err := strconv.Atoi(strings.TrimPrefix(spec, "parent:"))
		if err != nil || n < 1 {
			return &bio.Error{Code: bio.ErrInvalidRequest, Message: fmt.Sprintf("invalid conversation_id_from_path %q (expected parent:<N> with N>=1)", spec)}
		}
		return nil
	}
	if strings.HasPrefix(spec, "regex:") {
		expr := strings.TrimPrefix(spec, "regex:")
		if expr == "" {
			return &bio.Error{Code: bio.ErrInvalidRequest, Message: "conversation_id_from_path regex must not be empty"}
		}
		if _, err := regexp.Compile(expr); err != nil {
			return &bio.Error{Code: bio.ErrInvalidRequest, Message: "invalid conversation_id_from_path regex: " + err.Error()}
		}
		return nil
	}
	if strings.Contains(spec, "{conversation_id}") {
		return nil
	}
	return &bio.Error{Code: bio.ErrInvalidRequest, Message: fmt.Sprintf("unsupported conversation_id_from_path %q", spec)}
}

// DependencyCheck reports whether optional adapter dependencies (such as sqlite3)
// are available. Missing dependencies NEVER fail capture; they trigger graceful
// degradation to JSON/JSONL/cwd/path evidence with Degraded=true (SPEC-1.0 §7.3).
type DependencyCheck struct {
	Degraded bool
	Reason   string
}

// CheckAdapterRequires probes optional external dependencies via safeexec.LookPath.
// Passing a custom lookup func lets tests deterministically simulate missing sqlite3.
func CheckAdapterRequires(d AdapterDescriptor, lookPath func(string) (string, error)) DependencyCheck {
	if len(d.Requires) == 0 {
		return DependencyCheck{}
	}
	if lookPath == nil {
		lookPath = safeexec.LookPath
	}
	var missing []string
	for _, req := range d.Requires {
		req = strings.TrimSpace(req)
		if req == "" {
			continue
		}
		if _, err := lookPath(req); err != nil {
			missing = append(missing, req)
		}
	}
	if len(missing) > 0 {
		return DependencyCheck{
			Degraded: true,
			Reason:   "optional dependency unavailable (" + strings.Join(missing, ",") + "); degraded to JSON/JSONL/cwd/path evidence",
		}
	}
	return DependencyCheck{}
}

// AdapterFileCursor tracks incremental extraction state per source file.
// Per SPEC-1.0 §5.5 & §7.3, cursors store ZERO hashes of raw content.
type AdapterFileCursor struct {
	Dev               uint64   `json:"dev,omitempty"`
	Ino               uint64   `json:"ino,omitempty"`
	Size              int64    `json:"size"`
	Offset            int64    `json:"offset"`
	MtimeUnix         int64    `json:"mtime_unix"`
	TurnCount         int      `json:"turn_count"`
	ContextConvID     string   `json:"context_conv_id,omitempty"`
	ContextCWD        string   `json:"context_cwd,omitempty"`
	ContextWorkspaces []string `json:"context_workspaces,omitempty"`
	ContextModel      string   `json:"context_model,omitempty"`
	ContextTitle      string   `json:"context_title,omitempty"`
	UpdatedAt         string   `json:"updated_at,omitempty"`
}

// AdapterCursorStore stores all file cursors for one adapter under $SULA_BIO_DATA/spool/cursors/.
type AdapterCursorStore struct {
	Adapter string                       `json:"adapter"`
	Files   map[string]AdapterFileCursor `json:"files"`
}

func loadAdapterCursors(sp SpoolPaths, adapterName string) AdapterCursorStore {
	cs := AdapterCursorStore{Adapter: adapterName, Files: map[string]AdapterFileCursor{}}
	if !isValidAdapterName(adapterName) {
		return cs
	}
	raw, err := readRegularFileBounded(filepath.Join(sp.Cursors, adapterName+".json"), maxSpoolInboxFileBytes)
	if err != nil {
		return cs
	}
	var loaded AdapterCursorStore
	if json.Unmarshal(raw, &loaded) == nil && loaded.Files != nil {
		loaded.Adapter = adapterName
		return loaded
	}
	return cs
}

func cursorFileKey(fp string) string {
	canon := store.CanonicalPath(fp)
	sum := sha256.Sum256([]byte("sula-bio/cursor-path@1\x00" + canon))
	return "sha256:" + hex.EncodeToString(sum[:])
}

func lookupAdapterCursor(cs AdapterCursorStore, fp string) (AdapterFileCursor, bool) {
	if len(cs.Files) == 0 {
		return AdapterFileCursor{}, false
	}
	if cur, ok := cs.Files[cursorFileKey(fp)]; ok {
		return cur, true
	}
	if cur, ok := cs.Files[fp]; ok {
		return cur, true
	}
	return AdapterFileCursor{}, false
}

func redactPathValue(raw string, pol redact.Policy) string {
	if raw == "" {
		return ""
	}
	prefix := ""
	rest := raw
	for _, scheme := range []string{"file:///", "file://"} {
		if strings.HasPrefix(strings.ToLower(rest), scheme) {
			prefix = rest[:len(scheme)]
			rest = rest[len(scheme):]
			break
		}
	}
	// Preserve Windows drive prefix (e.g. "C:") separately so colons never suppress segment redaction (S0-2).
	if len(rest) >= 2 && ((rest[0] >= 'A' && rest[0] <= 'Z') || (rest[0] >= 'a' && rest[0] <= 'z')) && rest[1] == ':' {
		prefix += rest[:2]
		rest = rest[2:]
	}
	// Split on BOTH '/' and '\' preserving the exact original separators, and redact every segment individually!
	var out strings.Builder
	out.WriteString(prefix)
	segStart := 0
	flushSeg := func(end int) {
		if end <= segStart {
			return
		}
		seg := rest[segStart:end]
		if red := pol.Redact(seg); red.Count > 0 {
			out.WriteString(red.Text)
		} else {
			out.WriteString(seg)
		}
	}
	for i := 0; i < len(rest); i++ {
		if rest[i] == '/' || rest[i] == '\\' {
			flushSeg(i)
			out.WriteByte(rest[i])
			segStart = i + 1
		}
	}
	flushSeg(len(rest))
	joined := out.String()
	// Run full-string redaction as a second pass to catch multi-segment patterns (e.g. bearer/URL credentials).
	if full := pol.Redact(joined); full.Count > 0 {
		return full.Text
	}
	return joined
}

func storeAdapterCursor(cs *AdapterCursorStore, fp string, cur AdapterFileCursor, pol redact.Policy) {
	if cs.Files == nil {
		cs.Files = map[string]AdapterFileCursor{}
	}
	delete(cs.Files, fp)
	sanitized := cur
	sanitized.ContextConvID = pol.Redact(sanitized.ContextConvID).Text
	sanitized.ContextCWD = redactPathValue(sanitized.ContextCWD, pol)
	sanitized.ContextModel = pol.Redact(sanitized.ContextModel).Text
	sanitized.ContextTitle = pol.Redact(sanitized.ContextTitle).Text
	if len(sanitized.ContextWorkspaces) > 0 {
		ws := make([]string, len(sanitized.ContextWorkspaces))
		for i, u := range sanitized.ContextWorkspaces {
			ws[i] = redactPathValue(u, pol)
		}
		sanitized.ContextWorkspaces = ws
	}
	cs.Files[cursorFileKey(fp)] = sanitized
}

func saveAdapterCursors(sp SpoolPaths, cs AdapterCursorStore) error {
	if !isValidAdapterName(cs.Adapter) {
		return &bio.Error{Code: bio.ErrInvalidRequest, Message: fmt.Sprintf("invalid adapter cursor name %q", cs.Adapter)}
	}
	if err := sp.ensureDirs(); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(cs, "", "  ")
	if err != nil {
		return err
	}
	return store.WriteFileAtomic(filepath.Join(sp.Cursors, cs.Adapter+".json"), append(raw, '\n'), 0o600)
}

func readRegularFileBounded(filePath string, limit int64) ([]byte, error) {
	cleaned := filepath.Clean(filePath)
	root, err := store.OpenDirPinned(filepath.Dir(cleaned))
	if err != nil {
		return nil, err
	}
	defer root.Close()
	return store.ReadRegularBounded(root, filepath.Base(cleaned), limit)
}

// readBoundedJSONLLine reads one newline-terminated (or EOF-terminated) JSONL
// line from r without ever buffering more than maxBytes in memory. Oversized
// lines are drained in O(1) memory and flagged with oversized=true.
func readBoundedJSONLLine(r *bufio.Reader, maxBytes int) (line []byte, consumed int64, oversized bool, err error) {
	var buf []byte
	for {
		frag, rErr := r.ReadSlice('\n')
		consumed += int64(len(frag))
		if !oversized {
			if len(buf)+len(frag) <= maxBytes {
				buf = append(buf, frag...)
			} else {
				oversized = true
				buf = nil
			}
		}
		if errors.Is(rErr, bufio.ErrBufferFull) {
			continue
		}
		return buf, consumed, oversized, rErr
	}
}

// DiscoverAdapterFiles expands an adapter's declarative path patterns (supporting
// ~, $VAR / ${VAR} environment variables, {conversation_id} placeholders, spaces,
// single-segment *, ?, [...], and recursive ** globs at any position) against
// userHome. Never traverses symlinks outside regular directories.
func DiscoverAdapterFiles(d AdapterDescriptor, userHome string) []string {
	if d.Disabled {
		return nil
	}
	var found []string
	seen := make(map[string]bool)
	addMatches := func(matches []string) {
		for _, m := range matches {
			canon := filepath.Clean(m)
			if seen[canon] {
				continue
			}
			st, err := os.Lstat(canon)
			if err != nil || !st.Mode().IsRegular() || st.Mode()&os.ModeSymlink != 0 {
				continue
			}
			seen[canon] = true
			found = append(found, canon)
		}
	}

	// Coalesce patterns that share the same static prefix and start their glob tail
	// with "**" so sibling patterns (e.g. **/transcript_full.jsonl + **/transcript.jsonl)
	// walk the directory tree once instead of repeatedly.
	type starGroup struct {
		prefix string
		rests  [][]string
	}
	var starGroups []starGroup
	starGroupIdx := make(map[string]int)

	for _, pat := range d.Paths {
		expanded, ok := expandAdapterPattern(pat, userHome)
		if !ok || expanded == "" {
			continue
		}
		// Path template placeholder {conversation_id} matches any single segment during discovery.
		globPat := strings.ReplaceAll(expanded, "{conversation_id}", "*")
		staticPrefix, tailSegs, isStatic, valid := splitGlobPattern(globPat)
		if !valid {
			continue
		}
		if isStatic {
			st, err := os.Lstat(staticPrefix)
			if err == nil && st.Mode().IsRegular() && st.Mode()&os.ModeSymlink == 0 {
				addMatches([]string{staticPrefix})
			}
			continue
		}
		if len(tailSegs) > 0 && tailSegs[0] == "**" {
			rest := trimLeadingDoubleStars(tailSegs)
			if idx, exists := starGroupIdx[staticPrefix]; exists {
				starGroups[idx].rests = append(starGroups[idx].rests, rest)
			} else {
				starGroupIdx[staticPrefix] = len(starGroups)
				starGroups = append(starGroups, starGroup{prefix: staticPrefix, rests: [][]string{rest}})
			}
			continue
		}
		st, err := os.Stat(staticPrefix)
		if err != nil || !st.IsDir() {
			continue
		}
		var matches []string
		matchGlobDir(staticPrefix, tailSegs, &matches)
		addMatches(matches)
	}

	for _, grp := range starGroups {
		st, err := os.Stat(grp.prefix)
		if err != nil || !st.IsDir() {
			continue
		}
		var matches []string
		matchGlobDirMultiStar(grp.prefix, grp.rests, &matches)
		addMatches(matches)
	}

	slices.Sort(found)
	return filterPreferredSiblings(found, d.PreferSiblings)
}

// filterPreferredSiblings drops lower-priority transcript files when a higher-priority
// sibling (for example transcript_full.jsonl over transcript.jsonl) is present in the
// same directory, preventing both truncation and duplicate ingestion.
func filterPreferredSiblings(files []string, prefer map[string]string) []string {
	if len(files) < 2 {
		return files
	}
	rules := prefer
	if len(rules) == 0 {
		rules = map[string]string{"transcript.jsonl": "transcript_full.jsonl"}
	}
	byDir := make(map[string]map[string]bool)
	for _, fp := range files {
		dir := filepath.Dir(fp)
		if byDir[dir] == nil {
			byDir[dir] = make(map[string]bool)
		}
		byDir[dir][filepath.Base(fp)] = true
	}
	out := make([]string, 0, len(files))
	for _, fp := range files {
		base := filepath.Base(fp)
		if preferred, ok := rules[base]; ok && preferred != "" && preferred != base {
			if byDir[filepath.Dir(fp)][preferred] {
				continue
			}
		}
		out = append(out, fp)
	}
	return out
}

// expandAdapterPattern expands leading ~ and $VAR / ${VAR} environment references
// in a declarative path pattern. Returns ("", false) fail-closed if any referenced
// environment variable is unset or empty, preventing accidental root-level scans.
func expandAdapterPattern(pat, userHome string) (string, bool) {
	pat = strings.TrimSpace(pat)
	if pat == "" {
		return "", false
	}
	resolveHome := func() string {
		if strings.TrimSpace(userHome) != "" {
			return filepath.Clean(userHome)
		}
		if h := strings.TrimSpace(os.Getenv("HOME")); h != "" {
			return filepath.Clean(h)
		}
		if uh, err := os.UserHomeDir(); err == nil && strings.TrimSpace(uh) != "" {
			return filepath.Clean(uh)
		}
		return ""
	}

	if pat == "~" {
		h := resolveHome()
		if h == "" {
			return "", false
		}
		return filepath.ToSlash(h), true
	}
	if strings.HasPrefix(pat, "~/") {
		h := resolveHome()
		if h == "" {
			return "", false
		}
		pat = filepath.ToSlash(h) + "/" + pat[2:]
	}

	var b strings.Builder
	b.Grow(len(pat))
	for i := 0; i < len(pat); {
		if pat[i] != '$' {
			b.WriteByte(pat[i])
			i++
			continue
		}
		if i+1 < len(pat) && pat[i+1] == '{' {
			end := strings.IndexByte(pat[i+2:], '}')
			if end > 0 {
				name := pat[i+2 : i+2+end]
				if isEnvVarName(name) {
					val, ok := lookupAdapterEnv(name, resolveHome)
					if !ok {
						return "", false
					}
					b.WriteString(filepath.ToSlash(val))
					i = i + 2 + end + 1
					continue
				}
			}
			b.WriteByte(pat[i])
			i++
			continue
		}
		if i+1 < len(pat) && isEnvVarStart(pat[i+1]) {
			j := i + 2
			for j < len(pat) && isEnvVarCont(pat[j]) {
				j++
			}
			name := pat[i+1 : j]
			val, ok := lookupAdapterEnv(name, resolveHome)
			if !ok {
				return "", false
			}
			b.WriteString(filepath.ToSlash(val))
			i = j
			continue
		}
		b.WriteByte(pat[i])
		i++
	}
	return b.String(), true
}

func lookupAdapterEnv(name string, resolveHome func() string) (string, bool) {
	if name == "HOME" {
		h := resolveHome()
		return h, h != ""
	}
	val, ok := os.LookupEnv(name)
	val = strings.TrimSpace(val)
	return val, ok && val != ""
}

func isEnvVarStart(c byte) bool {
	return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || c == '_'
}

func isEnvVarCont(c byte) bool {
	return isEnvVarStart(c) || (c >= '0' && c <= '9')
}

func isEnvVarName(s string) bool {
	if s == "" || !isEnvVarStart(s[0]) {
		return false
	}
	for i := 1; i < len(s); i++ {
		if !isEnvVarCont(s[i]) {
			return false
		}
	}
	return true
}

func isASCIIAlpha(c byte) bool {
	return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z')
}

func hasGlobMeta(seg string) bool {
	return strings.ContainsAny(seg, "*?[")
}

func splitGlobPattern(pattern string) (staticPrefix string, tailSegs []string, isStatic bool, ok bool) {
	slashed := filepath.ToSlash(strings.TrimSpace(pattern))
	if slashed == "" {
		return "", nil, false, false
	}

	var root, rest string
	switch {
	case strings.HasPrefix(slashed, "/"):
		root = "/"
		rest = strings.TrimLeft(slashed, "/")
	case len(slashed) >= 2 && isASCIIAlpha(slashed[0]) && slashed[1] == ':':
		root = slashed[:2] + "/"
		rest = strings.TrimLeft(slashed[2:], "/")
	default:
		root = "."
		rest = slashed
	}

	rawSegs := strings.Split(rest, "/")
	segs := make([]string, 0, len(rawSegs))
	for _, s := range rawSegs {
		if s == "" || s == "." {
			continue
		}
		segs = append(segs, s)
	}

	firstGlob := len(segs)
	for i, s := range segs {
		if s == "**" || hasGlobMeta(s) {
			firstGlob = i
			break
		}
	}

	prefixParts := make([]string, 0, firstGlob+1)
	prefixParts = append(prefixParts, filepath.FromSlash(root))
	prefixParts = append(prefixParts, segs[:firstGlob]...)
	staticPrefix = filepath.Join(prefixParts...)
	if firstGlob == len(segs) {
		return staticPrefix, nil, true, true
	}
	return staticPrefix, segs[firstGlob:], false, true
}

func trimLeadingDoubleStars(segs []string) []string {
	for len(segs) > 0 && segs[0] == "**" {
		segs = segs[1:]
	}
	return segs
}

// matchGlobSegments resolves an already-expanded slash-normalized path pattern
// supporting spaces, dotfiles, arbitrary * / ? / [...] and ** segments at any
// position without traversing symlinked directories or matching symlinked files.
func matchGlobSegments(pattern string) []string {
	staticPrefix, tailSegs, isStatic, ok := splitGlobPattern(pattern)
	if !ok {
		return nil
	}
	if isStatic {
		st, err := os.Lstat(staticPrefix)
		if err != nil || !st.Mode().IsRegular() || st.Mode()&os.ModeSymlink != 0 {
			return nil
		}
		return []string{staticPrefix}
	}

	st, err := os.Stat(staticPrefix)
	if err != nil || !st.IsDir() {
		return nil
	}

	var results []string
	matchGlobDir(staticPrefix, tailSegs, &results)
	return results
}

func suffixMentionsLiteral(rest []string, name string) bool {
	for _, s := range rest {
		if !hasGlobMeta(s) && s == name {
			return true
		}
	}
	return false
}

func anySuffixMentionsLiteral(rests [][]string, name string) bool {
	for _, r := range rests {
		if suffixMentionsLiteral(r, name) {
			return true
		}
	}
	return false
}

func isNonRepeatingAnchorDir(name string) bool {
	switch name {
	case ".system_generated", "brain", "chats", ".logs":
		return true
	}
	return false
}

func isTranscriptTargetSuffix(rest []string) bool {
	if len(rest) == 0 {
		return false
	}
	if rest[0] == ".system_generated" {
		return true
	}
	last := rest[len(rest)-1]
	return last == "transcript.jsonl" || last == "transcript_full.jsonl" || strings.HasPrefix(last, "transcript")
}

func allTranscriptTargetSuffixes(rests [][]string) bool {
	if len(rests) == 0 {
		return false
	}
	for _, r := range rests {
		if !isTranscriptTargetSuffix(r) {
			return false
		}
	}
	return true
}

func isKnownNonTranscriptDir(name string) bool {
	switch name {
	case "steps", "tasks", "scratch", "builtin",
		"browser", "browser_recordings", "screenshots",
		"artifacts", "media", "images", "recordings", "snapshots",
		"code_tracker", "implicit", "knowledge",
		"plugins", "mcp", "annotations", "tool-results",
		"crashpad", "extensions", "telemetry",
		"node_modules", ".git", "cache", "caches", "blobs",
		"vendor", "__pycache__", ".venv":
		return true
	}
	return false
}

func shouldPruneDoubleStarDir(parentDir, childName string, rests [][]string) bool {
	// 1. Anchor non-reentry: if every suffix starts with the same non-repeating structural
	// directory (e.g. ".system_generated", "chats", ".logs"), the zero-level match in
	// parentDir already traversed parentDir/<childName>/... directly — never re-enter it via "**".
	if isNonRepeatingAnchorDir(childName) && len(rests) > 0 {
		allAnchor := true
		for _, r := range rests {
			if len(r) == 0 || hasGlobMeta(r[0]) || r[0] != childName {
				allAnchor = false
				break
			}
		}
		if allAnchor {
			return true
		}
	}

	// 2. Inside ".system_generated/", only "logs" (or a directory explicitly named in a suffix)
	// can contain conversation transcripts; prune heavy sibling subtrees like steps/ and tasks/.
	parentBase := filepath.Base(parentDir)
	if parentBase == ".system_generated" {
		if childName != "logs" && !anySuffixMentionsLiteral(rests, childName) {
			return true
		}
		return false
	}

	// 3. Inside "brain/<conv_id>/" when searching for transcript files, only descend into
	// transcript metadata/log containers (.system_generated, logs, .logs) or explicit suffix literals.
	if filepath.Base(filepath.Dir(parentDir)) == "brain" && allTranscriptTargetSuffixes(rests) {
		if childName != ".system_generated" && childName != "logs" && childName != ".logs" && !anySuffixMentionsLiteral(rests, childName) {
			return true
		}
		return false
	}

	// 4. Prune known non-transcript bulk directories unless explicitly named in a suffix.
	// Only transcript-shaped suffixes qualify: broad patterns such as
	// ~/.claude/projects/**/*.jsonl or ~/.gemini/tmp/**/chats/*.json have user-named
	// project directories under "**", and a project called "tasks" or "media" must
	// never be skipped by harvest.
	if allTranscriptTargetSuffixes(rests) && isKnownNonTranscriptDir(childName) && !anySuffixMentionsLiteral(rests, childName) {
		return true
	}
	return false
}

func matchGlobDirMultiStar(dir string, rests [][]string, out *[]string) {
	hasEmptyRest := false
	for _, rest := range rests {
		if len(rest) == 0 {
			hasEmptyRest = true
			continue
		}
		// Match zero directory levels for this suffix.
		matchGlobDir(dir, rest, out)
	}

	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	// Leaf conversation directory short-circuit: when searching for transcript files and
	// this directory contains ".system_generated/" (without a "brain/" container), it is
	// a leaf conversation directory — never descend into arbitrary sibling artifact dirs.
	isLeafConvDir := false
	if allTranscriptTargetSuffixes(rests) {
		hasSysGen := false
		hasBrain := false
		for _, e := range entries {
			if e.Type()&os.ModeSymlink != 0 || !e.IsDir() {
				continue
			}
			switch e.Name() {
			case ".system_generated":
				hasSysGen = true
			case "brain":
				hasBrain = true
			}
		}
		isLeafConvDir = hasSysGen && !hasBrain
	}
	for _, e := range entries {
		if e.Type()&os.ModeSymlink != 0 {
			continue
		}
		name := e.Name()
		child := filepath.Join(dir, name)
		if e.IsDir() {
			if isLeafConvDir && name != ".system_generated" && name != "logs" && name != ".logs" && !anySuffixMentionsLiteral(rests, name) {
				continue
			}
			if shouldPruneDoubleStarDir(dir, name, rests) {
				continue
			}
			matchGlobDirMultiStar(child, rests, out)
		} else if hasEmptyRest {
			if st, sErr := os.Lstat(child); sErr == nil && st.Mode().IsRegular() && st.Mode()&os.ModeSymlink == 0 {
				*out = append(*out, child)
			}
		}
	}
}

func matchGlobDir(dir string, segs []string, out *[]string) {
	if len(segs) == 0 {
		return
	}
	seg := segs[0]
	rest := segs[1:]

	if seg == "**" {
		rest = trimLeadingDoubleStars(rest)
		matchGlobDirMultiStar(dir, [][]string{rest}, out)
		return
	}

	if !hasGlobMeta(seg) {
		child := filepath.Join(dir, seg)
		st, err := os.Lstat(child)
		if err != nil || st.Mode()&os.ModeSymlink != 0 {
			return
		}
		if len(rest) == 0 {
			if st.Mode().IsRegular() {
				*out = append(*out, child)
			}
			return
		}
		if st.IsDir() {
			matchGlobDir(child, rest, out)
		}
		return
	}

	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	for _, e := range entries {
		if e.Type()&os.ModeSymlink != 0 {
			continue
		}
		ok, mErr := path.Match(seg, e.Name())
		if mErr != nil || !ok {
			continue
		}
		child := filepath.Join(dir, e.Name())
		if len(rest) == 0 {
			if !e.IsDir() {
				if st, sErr := os.Lstat(child); sErr == nil && st.Mode().IsRegular() && st.Mode()&os.ModeSymlink == 0 {
					*out = append(*out, child)
				}
			}
			continue
		}
		if e.IsDir() {
			matchGlobDir(child, rest, out)
		}
	}
}

// ExtractContext carries conversation-level context merged from sidecars,
// context_selectors, or Tier B hook payloads.
type ExtractContext struct {
	ConversationID        string
	CWD                   string
	WorkspaceURIs         []string
	Model                 string
	Title                 string
	EnvEntity             string
	SkipFallbackHydration bool
}

// ExtractFileWithAdapter runs a declarative AdapterDescriptor against filePath
// starting from prevCursor (if valid for the same inode/size), returning newly
// extracted TurnV1 records and the updated AdapterFileCursor.
func ExtractFileWithAdapter(d AdapterDescriptor, filePath string, prev AdapterFileCursor, seed ExtractContext, now time.Time) ([]TurnV1, AdapterFileCursor, error) {
	cleaned := filepath.Clean(filePath)
	parentRoot, err := store.OpenDirPinned(filepath.Dir(cleaned))
	if err != nil {
		return nil, prev, err
	}
	defer parentRoot.Close()
	f, st, err := store.OpenRegularPinned(parentRoot, filepath.Base(cleaned))
	if err != nil {
		return nil, prev, err
	}
	defer f.Close()
	dev, hasDev := store.FileDev(st)
	ino, hasIno := store.FileIno(st)
	size := st.Size()
	mtime := st.ModTime().UTC().Unix()

	// Check whether cursor is still valid for this file.
	sameFile := prev.Size > 0 && prev.Offset <= size
	if hasDev && hasIno && (prev.Dev != 0 || prev.Ino != 0) {
		if prev.Dev != dev || prev.Ino != ino {
			sameFile = false
		}
	}
	if !sameFile {
		prev = AdapterFileCursor{}
	}

	// Merge context: sidecar < prev cursor < hook seed.
	ctx := ExtractContext{
		ConversationID: prev.ContextConvID,
		CWD:            prev.ContextCWD,
		WorkspaceURIs:  slices.Clone(prev.ContextWorkspaces),
		Model:          prev.ContextModel,
		Title:          prev.ContextTitle,
	}
	if d.MetadataSidecar != nil {
		loadSidecarContext(d.MetadataSidecar, filePath, &ctx)
	}
	mergeExtractContext(&ctx, seed)
	// Single-file fallback hydration for brain/<conv_id>/.system_generated/logs/transcript*.jsonl
	// when caller (e.g., direct ExtractFileWithAdapter or IngestHook) did not batch-hydrate.
	if len(ctx.WorkspaceURIs) == 0 && !seed.SkipFallbackHydration {
		if _, _, ok := parseAgyBrainTranscriptPath(cleaned); ok {
			sqliteOK := false
			if _, err := safeexec.LookPath("sqlite3"); err == nil {
				sqliteOK = true
			}
			if hydrated := hydrateAgyMetadataBatch(context.Background(), []string{cleaned}, sqliteOK, safeexec.SystemRunner{}); len(hydrated) > 0 {
				if hctx, ok := hydrated[cleaned]; ok {
					mergeExtractContext(&ctx, hctx)
				}
			}
		}
	}

	var turns []TurnV1
	next := AdapterFileCursor{
		Dev:       dev,
		Ino:       ino,
		Size:      size,
		Offset:    prev.Offset,
		MtimeUnix: mtime,
		TurnCount: prev.TurnCount,
		UpdatedAt: now.UTC().Format(time.RFC3339),
	}

	switch d.FileFormat {
	case "json":
		// For whole-object JSON files, skip if size & mtime unchanged.
		if sameFile && prev.Size == size && prev.MtimeUnix == mtime {
			next.ContextConvID = ctx.ConversationID
			next.ContextCWD = ctx.CWD
			next.ContextWorkspaces = dedupeStrings(ctx.WorkspaceURIs)
			next.ContextModel = ctx.Model
			next.ContextTitle = ctx.Title
			return nil, next, nil
		}
		if size > maxWholeJSONBytes {
			return nil, prev, fmt.Errorf("E_BUDGET: file exceeds %d bytes", maxWholeJSONBytes)
		}
		raw, err := io.ReadAll(io.LimitReader(f, maxWholeJSONBytes+1))
		if err != nil {
			return nil, prev, err
		}
		if int64(len(raw)) > maxWholeJSONBytes {
			return nil, prev, fmt.Errorf("E_BUDGET: file exceeds %d bytes", maxWholeJSONBytes)
		}
		allTurns, err := extractJSONDocument(d, raw, filePath, &ctx, now)
		if err != nil {
			return nil, prev, err
		}
		if prev.TurnCount > 0 && prev.TurnCount <= len(allTurns) {
			turns = allTurns[prev.TurnCount:]
		} else {
			turns = allTurns
		}
		next.Offset = size
		next.TurnCount = len(allTurns)

	default: // "jsonl"
		if sameFile && prev.Offset == size {
			next.ContextConvID = ctx.ConversationID
			next.ContextCWD = ctx.CWD
			next.ContextWorkspaces = dedupeStrings(ctx.WorkspaceURIs)
			next.ContextModel = ctx.Model
			next.ContextTitle = ctx.Title
			return nil, next, nil
		}
		if prev.Offset > 0 {
			if _, err := f.Seek(prev.Offset, io.SeekStart); err != nil {
				return nil, prev, err
			}
		}
		r := bufio.NewReaderSize(f, 64*1024)
		offset := prev.Offset
		turnSeq := prev.TurnCount
		for {
			line, consumed, oversized, readErr := readBoundedJSONLLine(r, maxJSONLLineBytes)
			if oversized {
				if errors.Is(readErr, io.EOF) {
					return nil, prev, &bio.Error{Code: bio.ErrBudget, Message: "JSONL transcript line exceeds 16 MiB limit"}
				}
				if readErr != nil {
					return nil, prev, readErr
				}
				// Complete newline-terminated oversized line: advance offset and skip safely without OOM.
				offset += consumed
				continue
			}
			if len(line) > 0 {
				// Only consume complete newline-terminated lines, or final EOF line if valid JSON.
				trimmed := bytes.TrimSpace(line)
				if errors.Is(readErr, io.EOF) && !bytes.HasSuffix(line, []byte("\n")) {
					if len(trimmed) > 0 && !json.Valid(trimmed) {
						// Partial line still being written; stop before advancing offset.
						break
					}
				}
				offset += consumed
				if len(trimmed) > 0 {
					if t, ok := extractJSONLObject(d, trimmed, filePath, &ctx, turnSeq+1, now); ok {
						turnSeq++
						turns = append(turns, t)
					}
				}
			}
			if readErr != nil {
				if errors.Is(readErr, io.EOF) {
					break
				}
				return nil, prev, readErr
			}
		}
		next.Offset = offset
		next.TurnCount = turnSeq
	}

	next.ContextConvID = ctx.ConversationID
	next.ContextCWD = ctx.CWD
	next.ContextWorkspaces = dedupeStrings(ctx.WorkspaceURIs)
	next.ContextModel = ctx.Model
	next.ContextTitle = ctx.Title
	return turns, next, nil
}

func loadSidecarContext(sc *SidecarSpec, filePath string, ctx *ExtractContext) {
	dir := filepath.Dir(filePath)
	for _, rel := range sc.RelativePaths {
		if validateSidecarRelPath(rel) != nil {
			continue
		}
		p := filepath.Clean(filepath.Join(dir, filepath.FromSlash(rel)))
		raw, err := readRegularFileBounded(p, maxSidecarBytes)
		if err != nil {
			continue
		}
		var doc any
		if json.Unmarshal(raw, &doc) != nil {
			continue
		}
		if ctx.ConversationID == "" {
			ctx.ConversationID = evalFirstString(doc, sc.ConversationID)
		}
		if ctx.CWD == "" {
			ctx.CWD = evalFirstString(doc, sc.CWD)
		}
		ctx.WorkspaceURIs = dedupeStrings(append(ctx.WorkspaceURIs, evalAllStrings(doc, sc.WorkspaceFrom)...))
		if ctx.Title == "" {
			ctx.Title = evalFirstString(doc, sc.Title)
		}
	}
}

func mergeExtractContext(dst *ExtractContext, src ExtractContext) {
	if src.ConversationID != "" {
		dst.ConversationID = src.ConversationID
	}
	if src.CWD != "" {
		dst.CWD = src.CWD
	}
	if len(src.WorkspaceURIs) > 0 {
		dst.WorkspaceURIs = dedupeStrings(append(dst.WorkspaceURIs, src.WorkspaceURIs...))
	}
	if src.Model != "" {
		dst.Model = src.Model
	}
	if src.Title != "" {
		dst.Title = src.Title
	}
	if src.EnvEntity != "" {
		dst.EnvEntity = src.EnvEntity
	}
}

func extractJSONDocument(d AdapterDescriptor, raw []byte, filePath string, ctx *ExtractContext, now time.Time) ([]TurnV1, error) {
	var root any
	if err := json.Unmarshal(raw, &root); err != nil {
		return nil, &bio.Error{Code: bio.ErrInvalidRequest, Message: "invalid adapter JSON file: " + err.Error()}
	}
	if d.RootFields != nil {
		if v := evalFirstString(root, d.RootFields.ConversationID); v != "" {
			ctx.ConversationID = v
		}
		if v := evalFirstString(root, d.RootFields.CWD); v != "" {
			ctx.CWD = v
		}
		ctx.WorkspaceURIs = dedupeStrings(append(ctx.WorkspaceURIs, evalAllStrings(root, d.RootFields.WorkspaceFrom)...))
		if len(d.RootFields.FileURIsFrom) > 0 {
			ctx.WorkspaceURIs = dedupeStrings(append(ctx.WorkspaceURIs, extractEmbeddedFileURIs(root, d.RootFields.FileURIsFrom)...))
		}
		if v := evalFirstString(root, d.RootFields.Model); v != "" {
			ctx.Model = v
		}
		if v := evalFirstString(root, d.RootFields.Title); v != "" {
			ctx.Title = v
		}
	}
	ptr := d.RecordsPointer
	if ptr == "" {
		ptr = ""
	}
	vals := evalPointer(root, ptr)
	var records []any
	for _, v := range vals {
		if arr, ok := v.([]any); ok {
			records = append(records, arr...)
		} else {
			records = append(records, v)
		}
	}
	var out []TurnV1
	for _, rec := range records {
		if t, ok := buildTurnFromObject(d, rec, filePath, ctx, len(out)+1, now); ok {
			out = append(out, t)
		}
	}
	return out, nil
}

func jsonLineMayMatchContextSelectors(line []byte, selectors []ContextSelector) bool {
	if len(selectors) == 0 {
		return false
	}
	for _, cs := range selectors {
		if len(cs.FieldEquals) == 0 && len(cs.FieldExists) == 0 {
			return true
		}
		for ptr, val := range cs.FieldEquals {
			if val != "" && bytes.Contains(line, []byte(val)) {
				return true
			}
			key := strings.TrimPrefix(ptr, "/")
			if slash := strings.IndexByte(key, '/'); slash >= 0 {
				key = key[:slash]
			}
			if key != "" && bytes.Contains(line, []byte(`"`+key+`"`)) {
				return true
			}
		}
		for _, ptr := range cs.FieldExists {
			key := strings.TrimPrefix(ptr, "/")
			if slash := strings.IndexByte(key, '/'); slash >= 0 {
				key = key[:slash]
			}
			if key != "" && bytes.Contains(line, []byte(`"`+key+`"`)) {
				return true
			}
		}
	}
	return false
}

func extractJSONLObject(d AdapterDescriptor, line []byte, filePath string, ctx *ExtractContext, nextIndex int, now time.Time) (TurnV1, bool) {
	// Fast pre-skip for large excluded-type lines (e.g. 50-500 KiB TOOL_RESULT /
	// TOOL_OUTPUT / GENERIC payloads in transcript_full.jsonl) that cannot match
	// any ContextSelector, avoiding giant map[string]any allocations.
	if len(line) > 2048 && d.TurnSelector != nil {
		if blocked := d.TurnSelector.ExcludeFieldIn["/type"]; len(blocked) > 0 && !jsonLineMayMatchContextSelectors(line, d.ContextSelectors) {
			var hdr struct {
				Type string `json:"type"`
			}
			if json.Unmarshal(line, &hdr) == nil && hdr.Type != "" && slices.Contains(blocked, hdr.Type) {
				return TurnV1{}, false
			}
		}
	}
	var obj any
	if err := json.Unmarshal(line, &obj); err != nil {
		return TurnV1{}, false
	}
	// Apply context selectors first (a line may carry both context and turn content).
	for _, cs := range d.ContextSelectors {
		if matchContextSelector(obj, cs) {
			if v := evalFirstString(obj, cs.ConversationID); v != "" {
				ctx.ConversationID = v
			}
			if v := evalFirstString(obj, cs.CWD); v != "" {
				ctx.CWD = v
			}
			ctx.WorkspaceURIs = dedupeStrings(append(ctx.WorkspaceURIs, evalAllStrings(obj, cs.WorkspaceFrom)...))
			if len(cs.FileURIsFrom) > 0 {
				ctx.WorkspaceURIs = dedupeStrings(append(ctx.WorkspaceURIs, extractEmbeddedFileURIs(obj, cs.FileURIsFrom)...))
			}
			if v := evalFirstString(obj, cs.Model); v != "" {
				ctx.Model = v
			}
			if v := evalFirstString(obj, cs.Title); v != "" {
				ctx.Title = v
			}
		}
	}
	return buildTurnFromObject(d, obj, filePath, ctx, nextIndex, now)
}

func matchContextSelector(doc any, cs ContextSelector) bool {
	for ptr, want := range cs.FieldEquals {
		if evalFirstString(doc, []string{ptr}) != want {
			return false
		}
	}
	if len(cs.FieldExists) > 0 {
		anyHit := false
		for _, ptr := range cs.FieldExists {
			if len(evalPointer(doc, ptr)) > 0 {
				anyHit = true
				break
			}
		}
		if !anyHit {
			return false
		}
	}
	return true
}

func buildTurnFromObject(d AdapterDescriptor, doc any, filePath string, ctx *ExtractContext, fallbackIndex int, now time.Time) (TurnV1, bool) {
	if d.TurnSelector != nil {
		for ptr, want := range d.TurnSelector.FieldEquals {
			if evalFirstString(doc, []string{ptr}) != want {
				return TurnV1{}, false
			}
		}
		for ptr, allowed := range d.TurnSelector.FieldIn {
			got := evalFirstString(doc, []string{ptr})
			if !slices.Contains(allowed, got) {
				return TurnV1{}, false
			}
		}
		for ptr, blocked := range d.TurnSelector.ExcludeFieldIn {
			got := evalFirstString(doc, []string{ptr})
			if got != "" && slices.Contains(blocked, got) {
				return TurnV1{}, false
			}
		}
		for _, ptr := range d.TurnSelector.SkipIfTrue {
			for _, v := range evalPointer(doc, ptr) {
				if b, ok := v.(bool); ok && b {
					return TurnV1{}, false
				}
			}
		}
	}

	rawRole := evalFirstString(doc, d.Fields.Role)
	if rawRole == "" {
		return TurnV1{}, false
	}
	if d.TurnSelector != nil && len(d.TurnSelector.RoleMap) > 0 {
		if mapped, ok := d.TurnSelector.RoleMap[rawRole]; ok {
			rawRole = mapped
		} else if mapped, ok := d.TurnSelector.RoleMap[strings.ToLower(rawRole)]; ok {
			rawRole = mapped
		}
	}
	role := normalizeTurnRole(rawRole)

	parts := extractContentParts(doc, d.Fields.Content)
	if role == "user" && len(parts) > 0 {
		parts = cleanUserTurnParts(parts)
	}
	toolCalls := extractToolCalls(doc, d.Fields.ToolCallsFrom)
	if len(parts) == 0 && len(toolCalls) == 0 {
		return TurnV1{}, false
	}

	client := evalFirstString(doc, d.Fields.Client)
	if client == "" {
		client = d.Client
	}
	convID := evalFirstString(doc, d.Fields.ConversationID)
	if convID == "" {
		convID = ctx.ConversationID
	}
	if convID == "" {
		convID = extractConvIDFromPath(d, filePath)
	}
	if convID == "" {
		convID = fallbackConvIDFromPath(filePath)
	}
	if ctx.ConversationID == "" && convID != "" {
		ctx.ConversationID = convID
	}

	cwd := evalFirstString(doc, d.Fields.CWD)
	if cwd == "" {
		cwd = ctx.CWD
	} else if ctx.CWD == "" {
		ctx.CWD = cwd
	}

	wsURIs := evalAllStrings(doc, d.Fields.WorkspaceFrom)
	if len(wsURIs) > 0 {
		ctx.WorkspaceURIs = dedupeStrings(append(ctx.WorkspaceURIs, wsURIs...))
	}
	combinedWS := dedupeStrings(append(slices.Clone(ctx.WorkspaceURIs), wsURIs...))

	pathsTouched := evalAllStrings(doc, d.Fields.PathsTouchedFrom)
	if len(d.Fields.FileURIsFrom) > 0 {
		pathsTouched = dedupeStrings(append(pathsTouched, extractEmbeddedFileURIs(doc, d.Fields.FileURIsFrom)...))
	}

	model := evalFirstString(doc, d.Fields.Model)
	if model == "" {
		model = ctx.Model
	}
	title := evalFirstString(doc, d.Fields.Title)
	if title == "" {
		title = ctx.Title
	}
	ts := evalFirstString(doc, d.Fields.TS)
	if ts == "" {
		ts = now.UTC().Format(time.RFC3339)
	}
	comp := evalFirstString(doc, d.Fields.Completeness)
	if comp != "complete" && comp != "partial" {
		comp = "complete"
	}
	turnIndex := evalFirstInt(doc, d.Fields.TurnIndex)
	if turnIndex <= 0 {
		turnIndex = fallbackIndex
	}
	envEntity := evalFirstString(doc, d.Fields.EnvEntity)
	if envEntity == "" {
		envEntity = ctx.EnvEntity
	}

	return TurnV1{
		Format:         TurnV1Format,
		Client:         client,
		ConversationID: convID,
		TurnIndex:      turnIndex,
		Role:           role,
		TS:             ts,
		Completeness:   comp,
		ContentParts:   parts,
		Model:          model,
		CWD:            cwd,
		WorkspaceURIs:  combinedWS,
		PathsTouched:   pathsTouched,
		ToolCalls:      toolCalls,
		EnvEntity:      envEntity,
		Title:          title,
		Topic:          evalFirstString(doc, d.Fields.Topic),
		Summary:        evalFirstString(doc, d.Fields.Summary),
		Actor:          evalFirstString(doc, d.Fields.Actor),
		ActorRole:      evalFirstString(doc, d.Fields.ActorRole),
		Harness:        firstNonEmptyStr(evalFirstString(doc, d.Fields.Harness), d.Client),
		Scope:          evalFirstString(doc, d.Fields.Scope),
		IdempotencyKey: evalFirstString(doc, d.Fields.TurnID),
	}, true
}

func extractConvIDFromPath(d AdapterDescriptor, filePath string) string {
	fileSlash := filepath.ToSlash(filepath.Clean(filePath))
	// 1. Prefer an explicit {conversation_id} capture on a matching paths entry.
	for _, pat := range d.Paths {
		if strings.Contains(pat, "{conversation_id}") {
			if cid := matchPathTemplateConvID(pat, fileSlash); cid != "" {
				return cid
			}
		}
	}
	// 2. Fall back to descriptor-level conversation_id_from_path.
	if spec := strings.TrimSpace(d.ConversationIDFromPath); spec != "" {
		switch {
		case spec == "basename":
			if base := strings.TrimSuffix(filepath.Base(filePath), filepath.Ext(filePath)); base != "" {
				return base
			}
		case strings.HasPrefix(spec, "parent:"):
			if n, err := strconv.Atoi(strings.TrimPrefix(spec, "parent:")); err == nil && n >= 1 {
				p := filePath
				for i := 0; i < n; i++ {
					parent := filepath.Dir(p)
					if parent == p {
						return ""
					}
					p = parent
				}
				b := filepath.Base(p)
				if b != "" && b != "." && b != "/" {
					return b
				}
			}
		case strings.HasPrefix(spec, "regex:"):
			expr := strings.TrimPrefix(spec, "regex:")
			if re, err := regexp.Compile(expr); err == nil {
				if m := re.FindStringSubmatch(fileSlash); len(m) > 1 {
					if idx := re.SubexpIndex("conversation_id"); idx > 0 && idx < len(m) && strings.TrimSpace(m[idx]) != "" {
						return strings.TrimSpace(m[idx])
					}
					if strings.TrimSpace(m[1]) != "" {
						return strings.TrimSpace(m[1])
					}
				}
			}
		case strings.Contains(spec, "{conversation_id}"):
			if cid := matchPathTemplateConvID(spec, fileSlash); cid != "" {
				return cid
			}
		}
	}
	return ""
}

func matchPathTemplateConvID(tmpl, fileSlash string) string {
	tmplSlash := filepath.ToSlash(strings.TrimSpace(tmpl))
	if !strings.Contains(tmplSlash, "{conversation_id}") {
		return ""
	}
	rawPatSegs := splitCleanSlashSegs(tmplSlash)
	fileSegs := splitCleanSlashSegs(fileSlash)
	if len(rawPatSegs) == 0 || len(fileSegs) == 0 {
		return ""
	}

	patSegs := make([]string, 0, len(rawPatSegs)+1)
	anchored := strings.HasPrefix(tmplSlash, "/")
	for _, s := range rawPatSegs {
		if s == "~" || strings.Contains(s, "$") {
			anchored = false
			if len(patSegs) == 0 || patSegs[len(patSegs)-1] != "**" {
				patSegs = append(patSegs, "**")
			}
			continue
		}
		patSegs = append(patSegs, s)
	}
	if !anchored && (len(patSegs) == 0 || patSegs[0] != "**") {
		patSegs = append([]string{"**"}, patSegs...)
	}

	failed := make(map[[2]int]bool)
	var match func(pi, fi int) (string, bool)
	match = func(pi, fi int) (string, bool) {
		if pi == len(patSegs) && fi == len(fileSegs) {
			return "", true
		}
		if pi == len(patSegs) {
			return "", false
		}
		key := [2]int{pi, fi}
		if failed[key] {
			return "", false
		}
		p := patSegs[pi]
		if p == "**" {
			if cid, ok := match(pi+1, fi); ok {
				return cid, true
			}
			if fi < len(fileSegs) {
				if cid, ok := match(pi, fi+1); ok {
					return cid, true
				}
			}
			failed[key] = true
			return "", false
		}
		if fi == len(fileSegs) {
			failed[key] = true
			return "", false
		}
		f := fileSegs[fi]
		if pre, suf, hasPlaceholder := strings.Cut(p, "{conversation_id}"); hasPlaceholder {
			if strings.HasPrefix(f, pre) && strings.HasSuffix(f, suf) && len(f) > len(pre)+len(suf) {
				captured := f[len(pre) : len(f)-len(suf)]
				if _, ok := match(pi+1, fi+1); ok {
					return captured, true
				}
			}
			failed[key] = true
			return "", false
		}
		if ok, err := path.Match(p, f); err == nil && ok {
			if cid, matched := match(pi+1, fi+1); matched {
				return cid, true
			}
		}
		failed[key] = true
		return "", false
	}
	cid, ok := match(0, 0)
	if !ok {
		return ""
	}
	return strings.TrimSpace(cid)
}

func splitCleanSlashSegs(p string) []string {
	parts := strings.Split(p, "/")
	out := make([]string, 0, len(parts))
	for _, s := range parts {
		if s == "" || s == "." {
			continue
		}
		out = append(out, s)
	}
	return out
}

func fallbackConvIDFromPath(filePath string) string {
	base := strings.TrimSuffix(filepath.Base(filePath), filepath.Ext(filePath))
	switch strings.ToLower(base) {
	case "transcript", "log", "messages", "events", "chat", "session":
		// Walk ancestor directories skipping hidden dot-dirs and generic log folders.
		p := filepath.Dir(filePath)
		for i := 0; i < 4; i++ {
			b := filepath.Base(p)
			if b != "" && b != "." && b != "/" &&
				!strings.HasPrefix(b, ".") &&
				!strings.EqualFold(b, "logs") &&
				!strings.EqualFold(b, "log") &&
				!strings.EqualFold(b, "transcripts") {
				return b
			}
			parent := filepath.Dir(p)
			if parent == p {
				break
			}
			p = parent
		}
	}
	if base == "" {
		return "conv-default"
	}
	return base
}

func firstNonEmptyStr(vals ...string) string {
	for _, v := range vals {
		if s := strings.TrimSpace(v); s != "" {
			return s
		}
	}
	return ""
}

func extractContentParts(doc any, ptrs []string) []ContentPart {
	for _, ptr := range ptrs {
		vals := evalPointer(doc, ptr)
		for _, v := range vals {
			parts := coerceContentParts(v)
			if len(parts) > 0 {
				return parts
			}
		}
	}
	return nil
}

func coerceContentParts(v any) []ContentPart {
	switch x := v.(type) {
	case string:
		if strings.TrimSpace(x) == "" {
			return nil
		}
		return []ContentPart{{Type: "text", Text: x}}
	case []any:
		var out []ContentPart
		for _, item := range x {
			switch it := item.(type) {
			case string:
				if strings.TrimSpace(it) != "" {
					out = append(out, ContentPart{Type: "text", Text: it})
				}
			case map[string]any:
				typ, _ := it["type"].(string)
				if typ == "tool_use" {
					continue
				}
				txt, _ := it["text"].(string)
				if txt == "" {
					txt, _ = it["content"].(string)
				}
				if txt == "" {
					txt, _ = it["input_text"].(string)
				}
				if txt == "" {
					txt, _ = it["output_text"].(string)
				}
				if strings.TrimSpace(txt) != "" {
					if typ == "" {
						typ = "text"
					}
					out = append(out, ContentPart{Type: typ, Text: txt})
				}
			}
		}
		return out
	case map[string]any:
		if s, ok := x["text"].(string); ok && strings.TrimSpace(s) != "" {
			return []ContentPart{{Type: "text", Text: s}}
		}
		if s, ok := x["content"].(string); ok && strings.TrimSpace(s) != "" {
			return []ContentPart{{Type: "text", Text: s}}
		}
	}
	return nil
}

func extractToolCalls(doc any, ptrs []string) []map[string]any {
	var out []map[string]any
	for _, ptr := range ptrs {
		for _, v := range evalPointer(doc, ptr) {
			if m, ok := v.(map[string]any); ok {
				out = append(out, m)
			}
		}
	}
	return out
}

const (
	maxPointerDepth = 32
	maxPointerNodes = 4096
)

// evalPointer evaluates an RFC 6901 JSON Pointer against doc, with support for:
//   - standard RFC 6901 tokens (~1 -> /, ~0 -> ~, numeric array indices)
//   - deterministic single-level wildcard "*" (all array elements or sorted map values)
//   - simple array object filter "*[key=val]"
//   - recursive descendant wildcard "**" (0+ levels across nested maps/arrays)
//   - transparent descent into JSON-encoded string objects/arrays when further tokens follow
func evalPointer(doc any, ptr string) []any {
	if doc == nil {
		return nil
	}
	if ptr == "" {
		return []any{doc}
	}
	if !strings.HasPrefix(ptr, "/") {
		return nil
	}
	tokens := strings.Split(ptr[1:], "/")
	current := []any{doc}
	for _, rawTok := range tokens {
		tok := unescapeJSONPointer(rawTok)
		var next []any
		for _, cur := range current {
			if tok == "**" {
				collectDescendants(cur, 0, &next)
				if len(next) >= maxPointerNodes {
					break
				}
				continue
			}
			cur = maybeParseJSONContainerString(cur)
			switch node := cur.(type) {
			case map[string]any:
				if tok == "*" {
					keys := sortedMapKeys(node)
					for _, k := range keys {
						if v := node[k]; v != nil {
							next = append(next, v)
						}
					}
				} else if v, ok := node[tok]; ok && v != nil {
					next = append(next, v)
				}
			case []any:
				if tok == "*" {
					next = append(next, node...)
				} else if fk, fv, ok := parseWildcardFilter(tok); ok {
					for _, item := range node {
						if m, isMap := item.(map[string]any); isMap {
							if s, ok := m[fk].(string); ok && s == fv {
								next = append(next, item)
							}
						}
					}
				} else if idx, err := strconv.Atoi(tok); err == nil && idx >= 0 && idx < len(node) {
					next = append(next, node[idx])
				}
			}
			if len(next) >= maxPointerNodes {
				break
			}
		}
		current = next
		if len(current) == 0 {
			break
		}
	}
	return current
}

func maybeParseJSONContainerString(v any) any {
	s, ok := v.(string)
	if !ok {
		return v
	}
	trimmed := strings.TrimSpace(s)
	if len(trimmed) < 2 {
		return v
	}
	if (trimmed[0] == '{' && trimmed[len(trimmed)-1] == '}') ||
		(trimmed[0] == '[' && trimmed[len(trimmed)-1] == ']') {
		var parsed any
		if json.Unmarshal([]byte(trimmed), &parsed) == nil {
			return parsed
		}
	}
	return v
}

func collectDescendants(v any, depth int, out *[]any) {
	if v == nil || depth > maxPointerDepth || len(*out) >= maxPointerNodes {
		return
	}
	v = maybeParseJSONContainerString(v)
	*out = append(*out, v)
	if len(*out) >= maxPointerNodes || depth == maxPointerDepth {
		return
	}
	switch node := v.(type) {
	case map[string]any:
		for _, k := range sortedMapKeys(node) {
			collectDescendants(node[k], depth+1, out)
			if len(*out) >= maxPointerNodes {
				return
			}
		}
	case []any:
		for _, item := range node {
			collectDescendants(item, depth+1, out)
			if len(*out) >= maxPointerNodes {
				return
			}
		}
	}
}

func sortedMapKeys(m map[string]any) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}

// extractEmbeddedFileURIs evaluates ptrs against doc, walks all nested strings,
// and extracts valid RFC 8089 file:// URIs embedded in prose, markdown links,
// or structured content blocks.
func extractEmbeddedFileURIs(doc any, ptrs []string) []string {
	var uris []string
	var walk func(v any, depth int)
	walk = func(v any, depth int) {
		if v == nil || depth > maxPointerDepth {
			return
		}
		switch x := v.(type) {
		case string:
			uris = append(uris, scanFileURIsInString(x)...)
		case []any:
			for _, item := range x {
				walk(item, depth+1)
			}
		case map[string]any:
			for _, k := range sortedMapKeys(x) {
				walk(x[k], depth+1)
			}
		}
	}
	for _, ptr := range ptrs {
		for _, v := range evalPointer(doc, ptr) {
			walk(v, 0)
		}
	}
	return dedupeStrings(uris)
}

func scanFileURIsInString(s string) []string {
	if len(s) < len("file:///") {
		return nil
	}
	low := strings.ToLower(s)
	var out []string
	pos := 0
	for pos < len(s) {
		idx := strings.Index(low[pos:], "file://")
		if idx < 0 {
			break
		}
		start := pos + idx
		end := start + len("file://")
		for end < len(s) {
			c := s[end]
			if c <= ' ' || c == '"' || c == '\'' || c == '`' || c == '<' || c == '>' || c == ')' || c == ']' || c == '}' {
				break
			}
			end++
		}
		cand := strings.TrimRight(s[start:end], ".,;:!?")
		if len(cand) > len("file:///") {
			if _, err := store.FileURIToPath(cand); err == nil {
				out = append(out, cand)
			}
		}
		pos = end
	}
	return out
}

func unescapeJSONPointer(tok string) string {
	tok = strings.ReplaceAll(tok, "~1", "/")
	tok = strings.ReplaceAll(tok, "~0", "~")
	return tok
}

func parseWildcardFilter(tok string) (key, val string, ok bool) {
	if !strings.HasPrefix(tok, "*[") || !strings.HasSuffix(tok, "]") {
		return "", "", false
	}
	inner := tok[2 : len(tok)-1]
	k, v, found := strings.Cut(inner, "=")
	if !found || strings.TrimSpace(k) == "" {
		return "", "", false
	}
	return strings.TrimSpace(k), strings.TrimSpace(v), true
}

func evalFirstString(doc any, ptrs []string) string {
	for _, ptr := range ptrs {
		for _, v := range evalPointer(doc, ptr) {
			if s, ok := v.(string); ok && strings.TrimSpace(s) != "" {
				return strings.TrimSpace(s)
			}
		}
	}
	return ""
}

func evalFirstInt(doc any, ptrs []string) int {
	for _, ptr := range ptrs {
		for _, v := range evalPointer(doc, ptr) {
			switch x := v.(type) {
			case float64:
				return int(x)
			case int64:
				return int(x)
			case int:
				return x
			case string:
				if n, err := strconv.Atoi(strings.TrimSpace(x)); err == nil {
					return n
				}
			}
		}
	}
	return 0
}

func evalAllStrings(doc any, ptrs []string) []string {
	var out []string
	for _, ptr := range ptrs {
		for _, v := range evalPointer(doc, ptr) {
			switch x := v.(type) {
			case string:
				if s := strings.TrimSpace(x); s != "" {
					out = append(out, s)
				}
			case []any:
				for _, item := range x {
					if s, ok := item.(string); ok && strings.TrimSpace(s) != "" {
						out = append(out, strings.TrimSpace(s))
					}
				}
			}
		}
	}
	return dedupeStrings(out)
}
