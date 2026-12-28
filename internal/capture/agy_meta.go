package capture

import (
	"bufio"
	"bytes"
	"context"
	"encoding/csv"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/tynvik/sula-bio/internal/safeexec"
	"github.com/tynvik/sula-bio/internal/store"
)

const (
	agySQLiteBatchSize  = 500
	maxPbtxtBytes       = 256 << 10
	maxHistoryScanBytes = 16 << 20
)

var (
	rePbtxtTitle     = regexp.MustCompile(`(?m)^\s*title\s*:\s*("([^"\\]|\\.)*")`)
	rePbtxtWorkspace = regexp.MustCompile(`(?m)^\s*(?:workspace_uri|workspace_uris|workspace|cwd|repo_root)\s*:\s*("([^"\\]|\\.)*")`)
	rePbtxtFileURI   = regexp.MustCompile(`file://[^\s"'<>]+`)
)

// parseAgyBrainTranscriptPath recognizes
// <app_data_dir>/brain/<conv_id>/.system_generated/logs/transcript[_full].jsonl
// and returns (appDataDir, convID, true).
func parseAgyBrainTranscriptPath(fp string) (string, string, bool) {
	cleaned := filepath.Clean(fp)
	base := filepath.Base(cleaned)
	if base != "transcript.jsonl" && base != "transcript_full.jsonl" {
		return "", "", false
	}
	logsDir := filepath.Dir(cleaned)
	if filepath.Base(logsDir) != "logs" {
		return "", "", false
	}
	sysGenDir := filepath.Dir(logsDir)
	if filepath.Base(sysGenDir) != ".system_generated" {
		return "", "", false
	}
	convDir := filepath.Dir(sysGenDir)
	convID := filepath.Base(convDir)
	if convID == "" || convID == "." || convID == ".." {
		return "", "", false
	}
	brainDir := filepath.Dir(convDir)
	if filepath.Base(brainDir) != "brain" {
		return "", "", false
	}
	appDataDir := filepath.Dir(brainDir)
	if appDataDir == "" || appDataDir == "." || appDataDir == brainDir {
		return "", "", false
	}
	return appDataDir, convID, true
}

func isValidAgyConvIDForSQL(id string) bool {
	if id == "" || len(id) > 128 {
		return false
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.') {
			return false
		}
	}
	return true
}

// hydrateAgyMetadataBatch resolves workspace_uris and title for brain/<conv_id>
// transcripts via batched read-only SQLite queries (ro -> immutable fallback),
// with graceful degradation to annotations/<conv_id>.pbtxt and history.jsonl.
func hydrateAgyMetadataBatch(ctx context.Context, files []string, sqliteAvailable bool, runner safeexec.Runner) map[string]ExtractContext {
	type fileRef struct {
		path   string
		convID string
	}
	byAppDir := make(map[string][]fileRef)
	for _, fp := range files {
		appDir, convID, ok := parseAgyBrainTranscriptPath(fp)
		if !ok {
			continue
		}
		byAppDir[appDir] = append(byAppDir[appDir], fileRef{path: filepath.Clean(fp), convID: convID})
	}
	if len(byAppDir) == 0 {
		return nil
	}
	if runner == nil {
		runner = safeexec.SystemRunner{}
	}
	if ctx == nil {
		ctx = context.Background()
	}

	out := make(map[string]ExtractContext)
	for appDir, refs := range byAppDir {
		if ctx.Err() != nil {
			return out
		}
		byConv := make(map[string]ExtractContext, len(refs))
		uniqueIDs := make([]string, 0, len(refs))
		seenID := make(map[string]bool, len(refs))
		for _, r := range refs {
			if !seenID[r.convID] {
				seenID[r.convID] = true
				uniqueIDs = append(uniqueIDs, r.convID)
			}
		}
		slices.Sort(uniqueIDs)

		metaDir := resolveAgyMetadataDir(appDir)

		// 1. Batched read-only SQLite query against <app_data_dir>/conversation_summaries.db.
		dbPath := filepath.Join(metaDir, "conversation_summaries.db")
		if sqliteAvailable && isRegularNonSymlink(dbPath) {
			sqlIDs := make([]string, 0, len(uniqueIDs))
			for _, id := range uniqueIDs {
				if isValidAgyConvIDForSQL(id) {
					sqlIDs = append(sqlIDs, id)
				}
			}
			for start := 0; start < len(sqlIDs); start += agySQLiteBatchSize {
				if ctx.Err() != nil {
					break
				}
				end := min(start+agySQLiteBatchSize, len(sqlIDs))
				chunk := sqlIDs[start:end]
				rows, err := queryAgySummariesSQLite(ctx, runner, dbPath, chunk)
				if err != nil {
					continue
				}
				for cid, meta := range rows {
					cur := byConv[cid]
					mergeExtractContext(&cur, meta)
					byConv[cid] = cur
				}
			}
		}

		// 2. Fallback to annotations/<conv_id>.pbtxt for missing workspace_uris or title.
		missing := make(map[string]bool)
		for _, cid := range uniqueIDs {
			if ctx.Err() != nil {
				return out
			}
			cur := byConv[cid]
			if len(cur.WorkspaceURIs) == 0 || cur.Title == "" {
				if pbCtx, ok := readAgyPbtxtSidecar(metaDir, cid); ok {
					mergeExtractContext(&cur, pbCtx)
					byConv[cid] = cur
				}
			}
			if len(cur.WorkspaceURIs) == 0 || cur.Title == "" {
				missing[cid] = true
			}
		}

		// 3. Fallback to <app_data_dir>/history.jsonl for any still-unmatched conversations.
		if len(missing) > 0 {
			histMap := readAgyHistoryJSONL(ctx, metaDir, missing)
			for cid, hctx := range histMap {
				cur := byConv[cid]
				mergeExtractContext(&cur, hctx)
				byConv[cid] = cur
			}
		}

		for _, r := range refs {
			meta := byConv[r.convID]
			if meta.ConversationID == "" {
				meta.ConversationID = r.convID
			}
			if len(meta.WorkspaceURIs) > 0 || meta.Title != "" || meta.CWD != "" {
				out[r.path] = meta
			}
		}
	}
	return out
}

// resolveAgyMetadataDir returns the app data dir that holds the conversation
// index for appDir/brain. Normally that is appDir itself. When only brain/ was
// moved elsewhere (for example to another volume) and
// $HOME/.gemini/antigravity*/brain links to it, the index stays behind in the
// original app data dir, so metadata is read from there. Only links that the
// user keeps in their own app data dir are considered, and transcripts are still
// opened through their real path.
func resolveAgyMetadataDir(appDir string) string {
	if isRegularNonSymlink(filepath.Join(appDir, "conversation_summaries.db")) {
		return appDir
	}
	userHome, err := os.UserHomeDir()
	if err != nil || userHome == "" {
		return appDir
	}
	brain, err := os.Stat(filepath.Join(appDir, "brain"))
	if err != nil {
		return appDir
	}
	links, _ := filepath.Glob(filepath.Join(userHome, ".gemini", "antigravity*", "brain"))
	for _, link := range links {
		if st, err := os.Lstat(link); err != nil || st.Mode()&os.ModeSymlink == 0 {
			continue
		}
		if target, err := os.Stat(link); err == nil && os.SameFile(target, brain) {
			return filepath.Dir(link)
		}
	}
	return appDir
}

func isRegularNonSymlink(p string) bool {
	st, err := os.Lstat(p)
	return err == nil && st.Mode().IsRegular() && st.Mode()&os.ModeSymlink == 0
}

func queryAgySummariesSQLite(ctx context.Context, runner safeexec.Runner, dbPath string, convIDs []string) (map[string]ExtractContext, error) {
	if len(convIDs) == 0 {
		return nil, nil
	}
	runMode := func(mode string) ([]byte, error) {
		args := make([]string, 0, len(convIDs)+2)
		args = append(args, dbPath, mode)
		args = append(args, convIDs...)
		res, err := runner.Run(ctx, safeexec.Request{
			Op:      safeexec.OpSQLiteAgySummaries,
			Args:    args,
			Timeout: 5 * time.Second,
		})
		if err != nil {
			return nil, err
		}
		return res.Stdout, nil
	}
	raw, err := runMode("ro")
	if err != nil {
		// Automatic fallback when WAL sidecars cannot be opened in strict read-only mode.
		raw, err = runMode("immutable")
		if err != nil {
			return nil, err
		}
	}
	if len(bytes.TrimSpace(raw)) == 0 {
		return nil, nil
	}
	cr := csv.NewReader(bytes.NewReader(raw))
	cr.FieldsPerRecord = -1
	cr.LazyQuotes = true
	records, err := cr.ReadAll()
	if err != nil {
		return nil, err
	}
	out := make(map[string]ExtractContext, len(records))
	for _, rec := range records {
		if len(rec) < 2 {
			continue
		}
		cid := strings.TrimSpace(rec[0])
		if cid == "" {
			continue
		}
		var title string
		if len(rec) >= 2 {
			title = strings.TrimSpace(rec[1])
		}
		var uris []string
		if len(rec) >= 3 {
			uris = parseWorkspaceURIsField(rec[2])
		}
		out[cid] = ExtractContext{
			ConversationID: cid,
			Title:          title,
			WorkspaceURIs:  uris,
		}
	}
	return out, nil
}

// parseWorkspaceURIsField accepts JSON string arrays, single URIs, or newline/comma-separated paths.
func parseWorkspaceURIsField(raw string) []string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return nil
	}
	if strings.HasPrefix(s, "[") {
		var arr []any
		if err := json.Unmarshal([]byte(s), &arr); err == nil {
			var uris []string
			for _, item := range arr {
				switch v := item.(type) {
				case string:
					if t := strings.TrimSpace(v); t != "" {
						uris = append(uris, t)
					}
				case map[string]any:
					for _, k := range []string{"uri", "path", "workspace_uri", "workspaceUri"} {
						if sv, ok := v[k].(string); ok && strings.TrimSpace(sv) != "" {
							uris = append(uris, strings.TrimSpace(sv))
							break
						}
					}
				}
			}
			return dedupeStrings(uris)
		}
	}
	if strings.HasPrefix(s, "\"") && strings.HasSuffix(s, "\"") {
		if unq, err := strconv.Unquote(s); err == nil {
			s = strings.TrimSpace(unq)
		}
	}
	var parts []string
	if strings.ContainsAny(s, "\n\r;") {
		parts = strings.FieldsFunc(s, func(r rune) bool { return r == '\n' || r == '\r' || r == ';' })
	} else if strings.Contains(s, ",file://") || strings.Contains(s, ",/") || strings.Contains(s, ", ") {
		parts = strings.Split(s, ",")
	} else {
		parts = []string{s}
	}
	var uris []string
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p != "" {
			uris = append(uris, p)
		}
	}
	return dedupeStrings(uris)
}

func readAgyPbtxtSidecar(appDir, convID string) (ExtractContext, bool) {
	annDir := filepath.Join(appDir, "annotations")
	root, err := store.OpenDirPinned(annDir)
	if err != nil {
		return ExtractContext{}, false
	}
	defer root.Close()
	raw, err := store.ReadRegularBounded(root, convID+".pbtxt", maxPbtxtBytes)
	if err != nil || len(raw) == 0 {
		return ExtractContext{}, false
	}
	txt := string(raw)
	var ec ExtractContext
	ec.ConversationID = convID
	if m := rePbtxtTitle.FindStringSubmatch(txt); len(m) >= 2 {
		if unq, err := strconv.Unquote(m[1]); err == nil {
			ec.Title = strings.TrimSpace(unq)
		}
	}
	var uris []string
	for _, m := range rePbtxtWorkspace.FindAllStringSubmatch(txt, -1) {
		if len(m) >= 2 {
			if unq, err := strconv.Unquote(m[1]); err == nil {
				uris = append(uris, parseWorkspaceURIsField(unq)...)
			}
		}
	}
	for _, u := range rePbtxtFileURI.FindAllString(txt, -1) {
		uris = append(uris, strings.TrimSpace(u))
	}
	ec.WorkspaceURIs = dedupeStrings(uris)
	return ec, ec.Title != "" || len(ec.WorkspaceURIs) > 0
}

func readAgyHistoryJSONL(ctx context.Context, appDir string, want map[string]bool) map[string]ExtractContext {
	root, err := store.OpenDirPinned(appDir)
	if err != nil {
		return nil
	}
	defer root.Close()
	f, _, err := store.OpenRegularPinned(root, "history.jsonl")
	if err != nil {
		return nil
	}
	defer f.Close()
	out := make(map[string]ExtractContext)
	wantNeedles := make([][]byte, 0, len(want))
	for cid := range want {
		if cid != "" {
			wantNeedles = append(wantNeedles, []byte(cid))
		}
	}
	if len(wantNeedles) == 0 {
		return out
	}
	lineMentionsWanted := func(line []byte) bool {
		for _, needle := range wantNeedles {
			if bytes.Contains(line, needle) {
				return true
			}
		}
		return false
	}
	br := bufio.NewReaderSize(io.LimitReader(f, maxHistoryScanBytes), 64*1024)
	lineStep := 0
	for {
		lineStep++
		if lineStep&255 == 0 && ctx != nil && ctx.Err() != nil {
			return out
		}
		line, rErr := br.ReadBytes('\n')
		if len(line) > 0 {
			trimmed := bytes.TrimSpace(line)
			if len(trimmed) > 0 && lineMentionsWanted(trimmed) {
				var doc map[string]any
				if json.Unmarshal(trimmed, &doc) == nil {
					cid := evalFirstString(doc, []string{"/conversation_id", "/conversationId", "/session_id", "/id"})
					if cid != "" && want[cid] {
						ec := out[cid]
						ec.ConversationID = cid
						if t := evalFirstString(doc, []string{"/title", "/summary", "/metadata/title"}); t != "" && ec.Title == "" {
							ec.Title = t
						}
						if cwd := evalFirstString(doc, []string{"/cwd", "/workspace", "/metadata/cwd"}); cwd != "" && ec.CWD == "" {
							ec.CWD = cwd
						}
						ws := evalAllStrings(doc, []string{
							"/workspace_uris/*", "/workspaceUris/*", "/workspaces/*",
							"/metadata/workspace_uris/*", "/metadata/workspaceUris/*",
						})
						if len(ws) > 0 {
							ec.WorkspaceURIs = dedupeStrings(append(ec.WorkspaceURIs, ws...))
						}
						if ec.Title != "" || ec.CWD != "" || len(ec.WorkspaceURIs) > 0 {
							out[cid] = ec
						}
					}
				}
			}
		}
		if rErr != nil {
			break
		}
	}
	return out
}

// cleanUserTurnParts strips system-injected outer <USER_REQUEST> wrappers and trailing
// <ADDITIONAL_METADATA> / <USER_SETTINGS_CHANGE> blocks from user turns without harming
// ordinary prose that merely mentions those tag names.
func cleanUserTurnParts(parts []ContentPart) []ContentPart {
	out := make([]ContentPart, 0, len(parts))
	for _, p := range parts {
		if p.Type == "text" {
			cleaned := stripInjectedUserWrappers(p.Text)
			if cleaned == "" {
				continue
			}
			p.Text = cleaned
		}
		out = append(out, p)
	}
	return out
}

func stripInjectedUserWrappers(s string) string {
	cur := strings.TrimSpace(s)
	if cur == "" {
		return ""
	}
	// 1. Strip trailing system metadata blocks at the end of the turn.
	trailingTags := []struct{ open, close string }{
		{"<ADDITIONAL_METADATA>", "</ADDITIONAL_METADATA>"},
		{"<USER_SETTINGS_CHANGE>", "</USER_SETTINGS_CHANGE>"},
	}
	for {
		stripped := false
		for _, tag := range trailingTags {
			if strings.HasSuffix(cur, tag.close) {
				idx := strings.LastIndex(cur, tag.open)
				if idx == 0 || (idx > 0 && cur[idx-1] == '\n') {
					cur = strings.TrimSpace(cur[:idx])
					stripped = true
					break
				}
			}
		}
		if !stripped {
			break
		}
	}
	// 2. Strip outer <USER_REQUEST>...</USER_REQUEST> wrapper only when it wraps the entire message.
	const openReq = "<USER_REQUEST>"
	const closeReq = "</USER_REQUEST>"
	if strings.HasPrefix(cur, openReq) && strings.HasSuffix(cur, closeReq) {
		inner := cur[len(openReq) : len(cur)-len(closeReq)]
		// Only unwrap when there isn't a separate earlier </USER_REQUEST> closing tag
		// (guards against prose that coincidentally starts and ends with two distinct blocks).
		if !strings.Contains(inner, closeReq) {
			cur = strings.TrimSpace(inner)
		}
	}
	return cur
}

// UniversalJSONLDescriptor returns a vendor-agnostic declarative extractor capable of
// parsing standard multi-turn JSONL/JSON agent transcripts without vendor hardcoding.
func UniversalJSONLDescriptor(clientName string) AdapterDescriptor {
	client := strings.TrimSpace(clientName)
	if client == "" || client == "auto" {
		client = "universal"
	}
	return AdapterDescriptor{
		Format:      "sula-bio/adapter@1",
		Name:        "universal-jsonl",
		Client:      client,
		Description: "Vendor-agnostic structural JSONL transcript extractor.",
		FileFormat:  "jsonl",
		Paths:       []string{"~/.local/share/sula-bio/universal/*.jsonl"},
		PreferSiblings: map[string]string{
			"transcript.jsonl": "transcript_full.jsonl",
		},
		RetentionDays: 30,
		ContextSelectors: []ContextSelector{
			{
				FieldExists:    []string{"/cwd", "/workspace", "/workspace_uris", "/workspaceUris", "/workspaces", "/payload/cwd"},
				ConversationID: []string{"/conversation_id", "/conversationId", "/session_id", "/sessionId", "/payload/id"},
				CWD:            []string{"/cwd", "/workspace", "/payload/cwd", "/metadata/cwd"},
				WorkspaceFrom: []string{
					"/workspace_uris/*", "/workspaceUris/*", "/workspaces/*",
					"/metadata/workspace_uris/*", "/metadata/workspaceUris/*",
				},
				Title: []string{"/title", "/metadata/title"},
				Model: []string{"/model", "/metadata/model"},
			},
		},
		TurnSelector: &TurnSelector{
			ExcludeFieldIn: map[string][]string{
				"/type": {"GENERIC", "TOOL_RESULT", "TOOL_OUTPUT", "tool_result", "tool_output", "system_event", "summary", "file-history-snapshot"},
			},
			RoleMap: map[string]string{
				"USER_EXPLICIT":     "user",
				"USER_INPUT":        "user",
				"MODEL":             "assistant",
				"PLANNER_RESPONSE":  "assistant",
				"model":             "assistant",
				"agent":             "assistant",
				"human":             "user",
				"user_message":      "user",
				"assistant_message": "assistant",
			},
		},
		Fields: AdapterFieldMap{
			ConversationID: []string{"/conversation_id", "/conversationId", "/session_id", "/sessionId"},
			TurnIndex:      []string{"/turn_index", "/step_index", "/index"},
			Role:           []string{"/role", "/message/role", "/payload/role", "/author", "/source", "/type"},
			Content:        []string{"/content_parts", "/content", "/message/content", "/payload/content", "/parts", "/text", "/message/text"},
			TS:             []string{"/ts", "/timestamp", "/created_at", "/time"},
			Model:          []string{"/model", "/message/model", "/metadata/model"},
			CWD:            []string{"/cwd", "/workspace", "/payload/cwd", "/metadata/cwd"},
			WorkspaceFrom: []string{
				"/workspace_uris/*", "/workspaceUris/*", "/workspaces/*",
				"/metadata/workspace_uris/*", "/metadata/workspaceUris/*",
			},
			PathsTouchedFrom: []string{
				"/paths_touched/*", "/files_touched/*",
				"/tool_calls/**/Path", "/tool_calls/**/path",
				"/tool_calls/**/TargetFile", "/tool_calls/**/DirectoryPath",
				"/tool_calls/**/SearchPath", "/tool_calls/**/file_path",
			},
			FileURIsFrom:  []string{"/content", "/message/content", "/payload/content", "/text"},
			ToolCallsFrom: []string{"/tool_calls/*", "/toolCalls/*"},
			TurnID:        []string{"/turn_id", "/id", "/uuid"},
			Title:         []string{"/title", "/metadata/title"},
		},
	}
}
