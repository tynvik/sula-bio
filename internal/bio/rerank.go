package bio

import (
	"context"
	"math"
	"slices"
	"strings"
	"time"
)

// AssociationCandidate is one scored candidate (standing law, ledger entry, or
// session turn) produced by anchor + causal + lexical retrieval prior to
// reranking and SNR thresholding.
type AssociationCandidate struct {
	Kind           string   `json:"kind"` // "law" | "entry" | "session"
	ID             string   `json:"id"`
	Ref            string   `json:"ref"`
	Title          string   `json:"title,omitempty"`
	Topic          string   `json:"topic,omitempty"`
	Scope          string   `json:"scope,omitempty"`
	EntryKind      string   `json:"entry_kind,omitempty"`
	TemporalLaw    string   `json:"temporal_law,omitempty"`
	SourceType     string   `json:"source_type,omitempty"`
	Provenance     string   `json:"provenance,omitempty"`
	ActorRole      string   `json:"actor_role,omitempty"`
	Model          string   `json:"model,omitempty"`
	Harness        string   `json:"harness,omitempty"`
	Machine        string   `json:"machine,omitempty"`
	Snippet        string   `json:"snippet"`
	Timestamp      string   `json:"timestamp,omitempty"`
	Superseded     bool     `json:"superseded,omitempty"`
	Contested      bool     `json:"contested,omitempty"`
	Score          float64  `json:"score"`
	Hop            int      `json:"hop,omitempty"`
	Channels       int      `json:"channels,omitempty"`
	ViaPaths       []string `json:"via_paths,omitempty"`
	AnchorScore    float64  `json:"-"`
	GraphScore     float64  `json:"-"`
	LexicalScore   float64  `json:"-"`
	MatchedAnchors []string   `json:"matched_anchors,omitempty"`
	MatchedCues    []string   `json:"matched_cues,omitempty"`
	Via            []string   `json:"via,omitempty"`
	EvidenceRefs   []string   `json:"evidence_refs,omitempty"`
	SessionRefs    []string   `json:"session_refs,omitempty"`
	TimeBasis      TimeSource `json:"time_basis,omitempty"`
	SpanClass      SpanClass  `json:"-"`
	SpanTag        string     `json:"span_tag,omitempty"` // "undistilled" | "assistant" | "tool" | "paste"
	CardLevel      int        `json:"card_level,omitempty"`
	CardText       string     `json:"-"`
	Clipped        bool       `json:"clipped,omitempty"`
	OmittedTokens  int        `json:"omitted_tokens,omitempty"`
	CausalLinks    int        `json:"-"`
	IntentDirect   bool       `json:"-"`
	ExactTier      int        `json:"-"`
	CurrentTier    int        `json:"-"`
	IntentScore    float64    `json:"-"`
	RankTimeUnix   int64      `json:"-"`
}

// Reranker is the pluggable refinement slot for anchor-triggered associations.
// Future versions can attach a local lightweight reranker implementing this
// interface without changing CLI, MCP, or ledger schemas.
type Reranker interface {
	Rerank(ctx context.Context, cues []string, candidates []AssociationCandidate) ([]AssociationCandidate, error)
}

// GraphLexicalReranker is the default zero-dependency deterministic reranker
// combining multi-anchor cross-coverage, causal density, and phrase proximity.
type GraphLexicalReranker struct{}

func (GraphLexicalReranker) Rerank(ctx context.Context, cues []string, candidates []AssociationCandidate) ([]AssociationCandidate, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if len(candidates) == 0 {
		return nil, nil
	}
	lowCues := make([]string, 0, len(cues))
	for _, c := range cues {
		if t := strings.ToLower(strings.TrimSpace(c)); len(t) >= 3 {
			lowCues = append(lowCues, t)
		}
	}

	out := slices.Clone(candidates)
	for i := range out {
		c := &out[i]
		score := c.Score

		// 1. Multi-cue and multi-anchor cross-coverage bonus.
		if n := len(c.MatchedCues); n > 1 {
			score *= 1.0 + 0.14*float64(min(n-1, 4))
		}
		if n := len(c.MatchedAnchors); n > 1 {
			score *= 1.0 + 0.10*float64(min(n-1, 4))
		}

		// 2. Causal density bonus (grounded items linked across laws/entries/sessions).
		if c.CausalLinks > 0 && score > 0 {
			score += min(3.0, 0.75*float64(c.CausalLinks))
		}

		// 3. Verbatim cue phrase proximity bonus in title/snippet.
		lowTitle := strings.ToLower(c.Title)
		lowSnip := strings.ToLower(c.Snippet)
		phraseBoost := 0.0
		for _, lc := range lowCues {
			if len(lc) < 4 {
				continue
			}
			if lowTitle != "" && strings.Contains(lowTitle, lc) {
				phraseBoost = max(phraseBoost, 2.0)
			} else if lowSnip != "" && strings.Contains(lowSnip, lc) {
				phraseBoost = max(phraseBoost, 1.0)
			}
		}
		if score > 0 {
			score += phraseBoost
		}

		c.Score = math.Round(score*1000) / 1000
	}

	slices.SortFunc(out, compareAssociationCandidates)
	return out, nil
}

func assocKindPriority(c AssociationCandidate) int {
	switch c.Kind {
	case "law":
		return 0
	case "entry":
		switch c.EntryKind {
		case "boundary", "incident":
			return 1
		case "decision", "correction", "resolution":
			return 2
		default:
			return 3
		}
	case "session":
		return 4
	default:
		return 5
	}
}

func compareAssociationCandidates(a, b AssociationCandidate) int {
	if a.Score != b.Score {
		if a.Score > b.Score {
			return -1
		}
		return 1
	}
	pa, pb := assocKindPriority(a), assocKindPriority(b)
	if pa != pb {
		return pa - pb
	}
	at, _ := time.Parse(time.RFC3339Nano, a.Timestamp)
	bt, _ := time.Parse(time.RFC3339Nano, b.Timestamp)
	if n := bt.Compare(at); n != 0 {
		return n
	}
	return strings.Compare(a.Ref, b.Ref)
}
