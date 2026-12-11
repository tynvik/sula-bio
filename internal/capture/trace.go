package capture

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"time"

	"github.com/tynvik/sula-bio/internal/bio"
	"github.com/tynvik/sula-bio/internal/redact"
)

// TraceBreadcrumb is a Tier D liveness-only MCP breadcrumb written via lockless
// O_APPEND to host-level $SULA_BIO_DATA/spool/mcp/<YYYY-MM-DD>.jsonl (SPEC-1.0 §7.3).
// It is strictly liveness telemetry and MUST NEVER be treated as full transcript capture.
type TraceBreadcrumb struct {
	Format       string `json:"format"`
	TS           string `json:"ts"`
	Tool         string `json:"tool"`
	Entity       string `json:"entity,omitempty"`
	Status       string `json:"status"`
	Provenance   string `json:"provenance"`
	LivenessOnly bool   `json:"liveness_only"`
	Summary      string `json:"summary,omitempty"`
}

// TraceWriter appends lockless redacted trace@1 breadcrumbs to the host spool.
// On read-only media or write failure, breadcrumbs are discarded cleanly and
// counted in memory without ever failing the caller or touching any ledger.
type TraceWriter struct {
	HostDataDir string
	UserHome    string
	Policy      redact.Policy
	Now         func() time.Time
	discarded   atomic.Uint64
}

// DiscardedCount returns the number of trace@1 breadcrumbs discarded due to
// read-only media or unwritable host spool directories.
func (w *TraceWriter) DiscardedCount() uint64 {
	if w == nil {
		return 0
	}
	return w.discarded.Load()
}

// Emit appends one redacted, Unicode-normalized trace@1 breadcrumb via lockless
// O_APPEND to $SULA_BIO_DATA/spool/mcp/<YYYY-MM-DD>.jsonl.
func (w *TraceWriter) Emit(tool, entity, status, summary string) {
	if w == nil {
		return
	}
	sp, err := ResolveSpoolPaths(w.HostDataDir, w.UserHome)
	if err != nil {
		w.discarded.Add(1)
		return
	}
	now := time.Now().UTC()
	if w.Now != nil {
		now = w.Now().UTC()
	}
	pol := w.Policy
	clean := func(s string) string {
		r := pol.Redact(strings.TrimSpace(s))
		c, _ := bio.NormalizeInvisibleUnicode(r.Text)
		return c
	}
	b := TraceBreadcrumb{
		Format:       TraceV1Format,
		TS:           now.Format(time.RFC3339),
		Tool:         clean(tool),
		Entity:       clean(entity),
		Status:       clean(status),
		Provenance:   "told:agent",
		LivenessOnly: true,
		Summary:      clean(summary),
	}
	raw, err := json.Marshal(b)
	if err != nil {
		w.discarded.Add(1)
		return
	}
	raw = append(raw, '\n')

	if err := os.MkdirAll(sp.MCPTraces, 0o700); err != nil {
		w.discarded.Add(1)
		return
	}
	dayFile := filepath.Join(sp.MCPTraces, now.Format("2006-01-02")+".jsonl")
	f, err := os.OpenFile(dayFile, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		w.discarded.Add(1)
		return
	}
	_, wErr := f.Write(raw)
	cErr := f.Close()
	if wErr != nil || cErr != nil {
		w.discarded.Add(1)
	}
}
