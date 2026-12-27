package bio

import (
	"context"
	"fmt"
)

// RecallStage tracks the furthest retrieval pipeline stage reached by a session.
type RecallStage uint8

const (
	StageNone RecallStage = iota
	StageIndexed
	StageAdmitted
	StageActivated
	StageRendered
)

// String returns the canonical ASCII name of s.
func (s RecallStage) String() string {
	switch s {
	case StageIndexed:
		return "indexed"
	case StageAdmitted:
		return "admitted"
	case StageActivated:
		return "activated"
	case StageRendered:
		return "rendered"
	default:
		return "none"
	}
}

// StageTrace records the furthest stage reached per session ID without altering
// any retrieval, ranking, budget, or rendering behavior.
type StageTrace struct {
	Reached map[string]RecallStage // sid -> furthest stage
}

// NewStageTrace allocates an empty StageTrace.
func NewStageTrace() *StageTrace {
	return &StageTrace{Reached: map[string]RecallStage{}}
}

// Mark advances sid to at least stage. Safe to call on a nil receiver.
func (t *StageTrace) Mark(sid string, stage RecallStage) {
	if t == nil || sid == "" {
		return
	}
	if t.Reached == nil {
		t.Reached = map[string]RecallStage{}
	}
	if stage > t.Reached[sid] {
		t.Reached[sid] = stage
	}
}

type stageTraceCtxKey struct{}

// WithStageTrace attaches a nil-safe StageTrace to ctx so MCP callers can trace
// staged recall through the real MCP render path with zero schema changes.
func WithStageTrace(ctx context.Context, trace *StageTrace) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	if trace == nil {
		return ctx
	}
	return context.WithValue(ctx, stageTraceCtxKey{}, trace)
}

// StageTraceFromContext retrieves an attached StageTrace from ctx, or nil.
func StageTraceFromContext(ctx context.Context) *StageTrace {
	if ctx == nil {
		return nil
	}
	tr, _ := ctx.Value(stageTraceCtxKey{}).(*StageTrace)
	return tr
}

// ReplayCase defines one synthetic staged-recall evaluation case (P1.1).
type ReplayCase struct {
	ID     string     `json:"id"`
	Slice  string     `json:"slice"` // topic|paraphrase|xling_raw|xling_facets
	Cues   []string   `json:"cues,omitempty"`
	Facets [][]string `json:"facets,omitempty"`
	Target string     `json:"target_sid"`
}

// StageReport aggregates per-stage counts for one evaluation slice (P1.1/P1.2).
type StageReport struct {
	Slice                                     string
	N, Indexed, Admitted, Activated, Rendered int
}

// FormatConditionalRate formats num/den to 4 decimals or "n/a" when den == 0 (P1.2).
func FormatConditionalRate(num, den int) string {
	if den <= 0 {
		return "n/a"
	}
	return fmt.Sprintf("%.4f (%d/%d)", float64(num)/float64(den), num, den)
}

// EndToEndRecall returns Rend/N directly, or 0 when N == 0.
func (r StageReport) EndToEndRecall() float64 {
	if r.N <= 0 {
		return 0
	}
	return float64(r.Rendered) / float64(r.N)
}

// String renders the full conditional stage breakdown for r (P1.2).
func (r StageReport) String() string {
	return fmt.Sprintf("slice=%-12s N=%d | I/N=%s | A/I=%s | Act/A=%s | Rend/Act=%s | Rend/N=%s",
		r.Slice,
		r.N,
		FormatConditionalRate(r.Indexed, r.N),
		FormatConditionalRate(r.Admitted, r.Indexed),
		FormatConditionalRate(r.Activated, r.Admitted),
		FormatConditionalRate(r.Rendered, r.Activated),
		FormatConditionalRate(r.Rendered, r.N),
	)
}
