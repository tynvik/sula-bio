package harness

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

const (
	FenceStart       = "<!-- sula-bio:start v2 -->"
	legacyFenceStart = "<!-- sula-bio:start v1 -->"
	FenceEnd         = "<!-- sula-bio:end -->"
)

// DefaultPointerBody returns the lean (<= 15 lines) zero-burden v2 pointer block.
func DefaultPointerBody() string {
	return strings.TrimSpace(`
## Sula Bio (entity memory)
Machines, projects, volumes and devices here may carry a ledger managed by ` + "`sula-bio`" + `.
- Session start: call MCP ` + "`bio_context`" + `, then ` + "`bio_describe`" + ` for ` + "`@here`" + ` and ` + "`@host`" + ` (` + "`@here`" + ` never hides ` + "`@host`" + `; obey standing laws of both).
- Before editing modules, debugging errors, or revisiting past design: call ` + "`bio_associate`" + ` (pass file paths, symbols, error codes, or topics) or ` + "`bio_recall`" + ` / ` + "`bio_trace`" + ` for exact laws, decisions, and verbatim turns.
- Session transcripts are harvested automatically in the background (do not log chat turns manually); only call ` + "`bio_record`" + ` or ` + "`bio_law_update`" + ` (with ` + "`entity`" + ` and ` + "`idempotency_key`" + ` / ` + "`expect_head`" + ` + ` + "`op_id`" + `) for durable decisions, facts, or boundary changes.`)
}

// RenderFencedBlock wraps body inside the managed v1 fence markers.
func RenderFencedBlock(body string) string {
	return FenceStart + "\n" + strings.TrimSpace(body) + "\n" + FenceEnd
}

// CheckFence inspects existing markdown content for the managed fence block.
// Returns one of: "ok", "missing", "drifted", "malformed".
func CheckFence(content, expectedBody string) (string, error) {
	startIdx, endIdx, found, err := locateFence(content)
	if err != nil {
		return "malformed", err
	}
	if !found {
		return "missing", nil
	}
	current := content[startIdx : endIdx+len(FenceEnd)]
	want := RenderFencedBlock(expectedBody)
	if current != want {
		return "drifted", nil
	}
	return "ok", nil
}

// UpsertFencedBlock inserts or replaces the managed block without touching surrounding text.
func UpsertFencedBlock(content, body string) (string, bool, error) {
	block := RenderFencedBlock(body)
	startIdx, endIdx, found, err := locateFence(content)
	if err != nil {
		return content, false, err
	}
	if found {
		before := content[:startIdx]
		after := content[endIdx+len(FenceEnd):]
		updated := before + block + after
		return updated, updated != content, nil
	}

	updated := content + "\n" + block + "\n"
	return updated, true, nil
}

// RemoveFencedBlock removes the managed block while preserving all user content.
func RemoveFencedBlock(content string) (string, bool, error) {
	startIdx, endIdx, found, err := locateFence(content)
	if err != nil {
		return content, false, err
	}
	if !found {
		return content, false, nil
	}

	before := content[:startIdx]
	after := content[endIdx+len(FenceEnd):]

	before = strings.TrimSuffix(before, "\n")
	after = strings.TrimPrefix(after, "\n")
	updated := before + after
	return updated, updated != content, nil
}

func locateFence(content string) (startIdx, endIdx int, found bool, err error) {
	start := FenceStart
	if !strings.Contains(content, FenceStart) && strings.Contains(content, legacyFenceStart) {
		start = legacyFenceStart
	}
	startCount := strings.Count(content, FenceStart) + strings.Count(content, legacyFenceStart)
	endCount := strings.Count(content, FenceEnd)
	if startCount == 0 && endCount == 0 {
		return 0, 0, false, nil
	}
	if startCount != 1 || endCount != 1 {
		return 0, 0, false, fmt.Errorf("malformed sula-bio fence (starts=%d, ends=%d)", startCount, endCount)
	}
	startIdx = strings.Index(content, start)
	endIdx = strings.Index(content, FenceEnd)
	if endIdx < startIdx {
		return 0, 0, false, errors.New("malformed sula-bio fence (end precedes start)")
	}
	return startIdx, endIdx, true, nil
}

// writeFileAtomicPreservingMode writes updated text atomically and preserves existing file permissions.
func writeFileAtomicPreservingMode(path, content string) error {
	perm := os.FileMode(0o644)
	if st, err := os.Stat(path); err == nil {
		perm = st.Mode().Perm()
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".sula-bio-fence-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()
	if _, err := tmp.WriteString(content); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return err
	}
	cleanup = false
	return nil
}
