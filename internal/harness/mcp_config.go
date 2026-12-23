package harness

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
)

const (
	codexFenceStart = "# sula-bio:start"
	codexFenceEnd   = "# sula-bio:end"
)

// --- Antigravity JSON MCP config helpers ---

type mcpJSONDoc struct {
	exists  bool
	doc     map[string]json.RawMessage
	servers map[string]json.RawMessage
}

func readMCPJSON(path string) (mcpJSONDoc, error) {
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return mcpJSONDoc{
			exists:  false,
			doc:     map[string]json.RawMessage{},
			servers: map[string]json.RawMessage{},
		}, nil
	}
	if err != nil {
		return mcpJSONDoc{}, err
	}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return mcpJSONDoc{
			exists:  true,
			doc:     map[string]json.RawMessage{},
			servers: map[string]json.RawMessage{},
		}, nil
	}
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &doc); err != nil || doc == nil {
		if err == nil {
			err = errors.New("top-level value must be a JSON object")
		}
		return mcpJSONDoc{}, fmt.Errorf("invalid JSON in %s: %w", path, err)
	}
	servers := map[string]json.RawMessage{}
	if rawServers, ok := doc["mcpServers"]; ok && len(bytes.TrimSpace(rawServers)) > 0 && string(bytes.TrimSpace(rawServers)) != "null" {
		if err := json.Unmarshal(rawServers, &servers); err != nil || servers == nil {
			if err == nil {
				err = errors.New("mcpServers must be a JSON object")
			}
			return mcpJSONDoc{}, fmt.Errorf("invalid mcpServers in %s: %w", path, err)
		}
	}
	return mcpJSONDoc{
		exists:  true,
		doc:     doc,
		servers: servers,
	}, nil
}

func marshalMCPJSON(doc map[string]json.RawMessage, servers map[string]json.RawMessage) (string, error) {
	serversRaw, err := encodeJSONNoEscape(servers)
	if err != nil {
		return "", err
	}
	doc["mcpServers"] = json.RawMessage(bytes.TrimSpace(serversRaw))
	out, err := encodeJSONNoEscape(doc)
	if err != nil {
		return "", err
	}
	return string(out), nil
}

func encodeJSONNoEscape(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func desiredAgyMCPEntryRaw(bin string) (json.RawMessage, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(map[string]any{
		"command": bin,
		"args":    []string{"mcp"},
	}); err != nil {
		return nil, err
	}
	return json.RawMessage(bytes.TrimSpace(buf.Bytes())), nil
}

func agyMCPEntryMatches(raw json.RawMessage, bin string) bool {
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil || len(m) != 2 {
		return false
	}
	cmd, ok := m["command"].(string)
	if !ok || cmd != bin {
		return false
	}
	argsAny, ok := m["args"].([]any)
	if !ok || len(argsAny) != 1 {
		return false
	}
	arg0, ok := argsAny[0].(string)
	return ok && arg0 == "mcp"
}

// cleanLegacyAgyMCP removes the sula-bio entry from a legacy plugin
// mcp_config.json. When sula-bio is the sole entry and no other top-level keys
// exist, the file is deleted; otherwise only sula-bio is removed and all other
// servers and keys are preserved.
func cleanLegacyAgyMCP(path string, doc mcpJSONDoc, dryRun bool) (removedFile bool, changed bool, err error) {
	if _, hasLegacy := doc.servers["sula-bio"]; !hasLegacy {
		return false, false, nil
	}
	if len(doc.servers) == 1 && len(doc.doc) == 1 {
		if !dryRun {
			if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
				return false, false, err
			}
		}
		return true, true, nil
	}
	delete(doc.servers, "sula-bio")
	updated, err := marshalMCPJSON(doc.doc, doc.servers)
	if err != nil {
		return false, false, err
	}
	if !dryRun {
		if err := writeFileAtomicPreservingMode(path, updated); err != nil {
			return false, false, err
		}
	}
	return false, true, nil
}

// --- Codex TOML MCP config helpers ---

func renderCodexMCPBlock(bin string) string {
	return fmt.Sprintf("%s\n[mcp_servers.sula-bio]\ncommand = %s\nargs = [\"mcp\"]\n%s",
		codexFenceStart, strconv.Quote(bin), codexFenceEnd)
}

func locateCodexFence(content string) (startIdx, endIdx int, found bool, err error) {
	startCount := strings.Count(content, codexFenceStart)
	endCount := strings.Count(content, codexFenceEnd)
	if startCount == 0 && endCount == 0 {
		return 0, 0, false, nil
	}
	if startCount != 1 || endCount != 1 {
		return 0, 0, false, fmt.Errorf("malformed sula-bio codex MCP block (starts=%d, ends=%d)", startCount, endCount)
	}
	startIdx = strings.Index(content, codexFenceStart)
	endIdx = strings.Index(content, codexFenceEnd)
	if endIdx < startIdx {
		return 0, 0, false, errors.New("malformed sula-bio codex MCP block (end precedes start)")
	}
	return startIdx, endIdx, true, nil
}

// checkCodexMCPConfig inspects ~/.codex/config.toml content and returns one of:
// "ok", "missing", "drifted", "malformed".
func checkCodexMCPConfig(content, bin string) (string, error) {
	startIdx, endIdx, found, err := locateCodexFence(content)
	if err != nil {
		return "malformed", err
	}
	if found {
		current := content[startIdx : endIdx+len(codexFenceEnd)]
		if current != renderCodexMCPBlock(bin) {
			return "drifted", nil
		}
		return "ok", nil
	}
	if hasCodexMCPSulaBio(content) {
		return "ok", nil
	}
	return "missing", nil
}

// upsertCodexMCPBlock inserts or updates the managed [mcp_servers.sula-bio] block.
// If an unmanaged [mcp_servers.sula-bio] definition already exists, it is left untouched.
func upsertCodexMCPBlock(content, bin string) (string, bool, error) {
	block := renderCodexMCPBlock(bin)
	startIdx, endIdx, found, err := locateCodexFence(content)
	if err != nil {
		return content, false, err
	}
	if found {
		before := content[:startIdx]
		after := content[endIdx+len(codexFenceEnd):]
		updated := before + block + after
		return updated, updated != content, nil
	}
	if hasCodexMCPSulaBio(content) {
		return content, false, nil
	}
	if content == "" {
		return block + "\n", true, nil
	}
	sep := "\n\n"
	if strings.HasSuffix(content, "\n\n") {
		sep = ""
	} else if strings.HasSuffix(content, "\n") {
		sep = "\n"
	}
	return content + sep + block + "\n", true, nil
}

// removeCodexMCPBlock removes only the managed # sula-bio:start ... # sula-bio:end block,
// preserving all other TOML tables, entries, and comments.
func removeCodexMCPBlock(content string) (string, bool, error) {
	startIdx, endIdx, found, err := locateCodexFence(content)
	if err != nil {
		return content, false, err
	}
	if !found {
		return content, false, nil
	}
	before := content[:startIdx]
	after := content[endIdx+len(codexFenceEnd):]
	after = strings.TrimPrefix(after, "\r\n")
	after = strings.TrimPrefix(after, "\n")
	if strings.TrimSpace(before) == "" && strings.TrimSpace(after) == "" {
		return "", content != "", nil
	}
	if strings.TrimSpace(after) == "" {
		before = strings.TrimRight(before, "\r\n")
		if before != "" {
			before += "\n"
		}
		return before, before != content, nil
	}
	if strings.TrimSpace(before) == "" {
		return after, after != content, nil
	}
	before = strings.TrimRight(before, "\r\n") + "\n\n"
	updated := before + strings.TrimLeft(after, "\r\n")
	return updated, updated != content, nil
}

// hasCodexMCPSulaBio returns true only when TOML defines a real mcp_servers.sula-bio
// table, subtable, or key (e.g. [mcp_servers.sula-bio], [mcp_servers."sula-bio"],
// [mcp_servers.'sula-bio'], or sula-bio under [mcp_servers]). It never matches
// comments, string values, or unrelated tables such as [projects.".../sula-bio"].
func hasCodexMCPSulaBio(content string) bool {
	var currentTable []string
	multilineDelim := "" // `"""` or `'''` when inside a multi-line string

	lines := strings.Split(content, "\n")
	for _, rawLine := range lines {
		line := strings.TrimRight(rawLine, "\r")
		if multilineDelim != "" {
			if idx := findMultilineEnd(line, multilineDelim); idx >= 0 {
				multilineDelim = ""
			}
			continue
		}
		cleaned, nextML := stripTOMLCommentAndTrackMultiline(line)
		trimmed := strings.TrimSpace(cleaned)
		if trimmed == "" {
			multilineDelim = nextML
			continue
		}

		// Table header: [a.b] or [[a.b]]
		if strings.HasPrefix(trimmed, "[") {
			var inner string
			switch {
			case strings.HasPrefix(trimmed, "[[") && strings.HasSuffix(trimmed, "]]"):
				inner = trimmed[2 : len(trimmed)-2]
			case strings.HasSuffix(trimmed, "]"):
				inner = trimmed[1 : len(trimmed)-1]
			default:
				multilineDelim = nextML
				continue
			}
			segs, ok := parseTOMLKeyPath(inner)
			if ok && len(segs) > 0 {
				currentTable = segs
				if isMCPServersSulaBioPath(currentTable) {
					return true
				}
			}
			multilineDelim = nextML
			continue
		}

		// Key = Value statement
		if eqIdx := findUnquotedByte(trimmed, '='); eqIdx > 0 {
			lhs := strings.TrimSpace(trimmed[:eqIdx])
			segs, ok := parseTOMLKeyPath(lhs)
			if ok && len(segs) > 0 {
				full := make([]string, 0, len(currentTable)+len(segs))
				full = append(full, currentTable...)
				full = append(full, segs...)
				if isMCPServersSulaBioPath(full) {
					return true
				}
			}
		}
		multilineDelim = nextML
	}
	return false
}

func isMCPServersSulaBioPath(segs []string) bool {
	return len(segs) >= 2 && segs[0] == "mcp_servers" && segs[1] == "sula-bio"
}

func findMultilineEnd(line, delim string) int {
	for i := 0; i+3 <= len(line); i++ {
		if delim == `"""` && line[i] == '\\' {
			i++
			continue
		}
		if line[i:i+3] == delim {
			return i + 3
		}
	}
	return -1
}

// stripTOMLCommentAndTrackMultiline removes any unquoted trailing `# ...` comment
// and reports whether an unclosed multi-line string (`"""` or `'''`) remains open.
func stripTOMLCommentAndTrackMultiline(line string) (string, string) {
	inBasic := false
	inLiteral := false
	inML := ""
	for i := 0; i < len(line); i++ {
		if inML != "" {
			if inML == `"""` && line[i] == '\\' {
				i++
				continue
			}
			if i+3 <= len(line) && line[i:i+3] == inML {
				inML = ""
				i += 2
			}
			continue
		}
		if inBasic {
			if line[i] == '\\' {
				i++
				continue
			}
			if line[i] == '"' {
				inBasic = false
			}
			continue
		}
		if inLiteral {
			if line[i] == '\'' {
				inLiteral = false
			}
			continue
		}
		if line[i] == '#' {
			return line[:i], ""
		}
		if i+3 <= len(line) && (line[i:i+3] == `"""` || line[i:i+3] == `'''`) {
			inML = line[i : i+3]
			i += 2
			continue
		}
		if line[i] == '"' {
			inBasic = true
		} else if line[i] == '\'' {
			inLiteral = true
		}
	}
	return line, inML
}

func findUnquotedByte(s string, target byte) int {
	inBasic := false
	inLiteral := false
	for i := 0; i < len(s); i++ {
		if inBasic {
			if s[i] == '\\' {
				i++
				continue
			}
			if s[i] == '"' {
				inBasic = false
			}
			continue
		}
		if inLiteral {
			if s[i] == '\'' {
				inLiteral = false
			}
			continue
		}
		if s[i] == '"' {
			inBasic = true
			continue
		}
		if s[i] == '\'' {
			inLiteral = true
			continue
		}
		if s[i] == target {
			return i
		}
	}
	return -1
}

// parseTOMLKeyPath parses a dotted TOML key path such as
// `mcp_servers."sula-bio"` or `projects."/tmp/Projects/sula-bio"`.
func parseTOMLKeyPath(raw string) ([]string, bool) {
	var segs []string
	i := 0
	n := len(raw)
	for {
		for i < n && (raw[i] == ' ' || raw[i] == '\t') {
			i++
		}
		if i >= n {
			return nil, false
		}
		var seg string
		switch raw[i] {
		case '"':
			j := i + 1
			for j < n {
				if raw[j] == '\\' {
					j += 2
					continue
				}
				if raw[j] == '"' {
					break
				}
				j++
			}
			if j >= n || raw[j] != '"' {
				return nil, false
			}
			unq, err := strconv.Unquote(raw[i : j+1])
			if err != nil {
				return nil, false
			}
			seg = unq
			i = j + 1
		case '\'':
			j := i + 1
			for j < n && raw[j] != '\'' {
				j++
			}
			if j >= n || raw[j] != '\'' {
				return nil, false
			}
			seg = raw[i+1 : j]
			i = j + 1
		default:
			j := i
			for j < n && raw[j] != '.' && raw[j] != ' ' && raw[j] != '\t' {
				c := raw[j]
				if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '-') {
					return nil, false
				}
				j++
			}
			if j == i {
				return nil, false
			}
			seg = raw[i:j]
			i = j
		}
		segs = append(segs, seg)
		for i < n && (raw[i] == ' ' || raw[i] == '\t') {
			i++
		}
		if i >= n {
			return segs, true
		}
		if raw[i] != '.' {
			return nil, false
		}
		i++
	}
}
