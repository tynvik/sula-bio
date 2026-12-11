package bio

import (
	"encoding/json"
	"slices"
	"strings"
	"time"

	"github.com/tynvik/sula-bio/internal/store"
)

// EntryMeta holds compact per-entry metadata needed by fast status computation.
type EntryMeta struct {
	ID                string            `json:"id"`
	RelPath           string            `json:"p"`
	RecordSHA256      string            `json:"sha"`
	Kind              string            `json:"k"`
	Topic             string            `json:"tp"`
	SourceType        string            `json:"st"`
	ObservationMode   string            `json:"om,omitempty"`
	TemporalLaw       string            `json:"tl,omitempty"`
	RecordedAt        string            `json:"ra"`
	HasEvidence       bool              `json:"ev,omitempty"`
	Erased            bool              `json:"er,omitempty"`
	Supersedes        string            `json:"su,omitempty"`
	AdditionalParents []string          `json:"ap,omitempty"`
	Resolves          []string          `json:"rs,omitempty"`
	ConflictsWith     []string          `json:"cw,omitempty"`
	IncompleteGroups  map[string]string `json:"ig,omitempty"`
}

func (e EntryMeta) EffectiveTemporalLaw() string {
	if e.TemporalLaw != "" {
		return e.TemporalLaw
	}
	if IsGrainKind(e.Kind) {
		return "grain"
	}
	return "state"
}

func (e EntryMeta) parents() []string {
	parents := slices.Concat(e.AdditionalParents, e.Resolves)
	if e.Supersedes != "" {
		parents = append(parents, e.Supersedes)
	}
	return parents
}

// EntriesFastSummary is the result of incremental SBEC01 entry metadata scanning.
type EntriesFastSummary struct {
	Entries     []EntryMeta
	LedgerHead  string
	LegacyCount int
	LegacyHead  string
	TempResidue int
	FromCache   bool
}

// SupersededEntriesFromMeta computes the superseded entry set from EntryMeta records.
func SupersededEntriesFromMeta(entries []EntryMeta) map[string]bool {
	byID := make(map[string]EntryMeta, len(entries))
	for _, e := range entries {
		byID[e.ID] = e
	}
	out := map[string]bool{}
	for _, e := range entries {
		if e.Erased {
			continue
		}
		for _, id := range e.parents() {
			if target, ok := byID[id]; ok && target.EffectiveTemporalLaw() == "grain" {
				if e.Kind == "correction" && e.Supersedes == id {
					out[id] = true
				}
				continue
			}
			out[id] = true
		}
	}
	return out
}

// SummarizeEntriesFast loads entry metadata incrementally via SBEC01
// (PrivateRoot/local/entry_catalog.bin). When allowWriteCache is false,
// zero disk writes occur.
func SummarizeEntriesFast(h *store.Home, cfg Config, _ time.Time, allowWriteCache bool) (EntriesFastSummary, error) {
	entries, fromCache, err := loadEntriesCatalogedWithInfo(h, cfg, allowWriteCache)
	if err != nil {
		return EntriesFastSummary{}, err
	}
	tempCount := 0
	if dir, oErr := h.Root().Open("entries"); oErr == nil {
		if items, rErr := dir.ReadDir(-1); rErr == nil {
			for _, it := range items {
				if strings.HasPrefix(it.Name(), ".tmp-") {
					tempCount++
				}
			}
		}
		_ = dir.Close()
	}

	metas := make([]EntryMeta, 0, len(entries))
	for _, e := range entries {
		em := EntryMeta{
			ID:                e.ID,
			RelPath:           e.RelPath,
			RecordSHA256:      e.SealHex(),
			Kind:              e.Kind,
			Topic:             e.Topic,
			SourceType:        e.SourceType,
			TemporalLaw:       e.EffectiveTemporalLaw(),
			RecordedAt:        e.RecordedAt,
			HasEvidence:       len(e.EvidenceRefs) > 0,
			Erased:            e.Erased,
			Supersedes:        e.Supersedes,
			AdditionalParents: e.AdditionalParents,
			Resolves:          e.Resolves,
			ConflictsWith:     e.ConflictsWith,
		}
		if e.SourceType == "observed" && !e.Erased {
			em.ObservationMode = "live"
			if e.KeyNS == "trace" {
				em.ObservationMode = "trace"
			}
			if em.ObservationMode == "live" {
				var snap struct {
					Incomplete map[string]string `json:"incomplete_groups"`
				}
				if json.Unmarshal([]byte(e.Body), &snap) == nil && len(snap.Incomplete) > 0 {
					em.IncompleteGroups = snap.Incomplete
				}
			}
		}
		metas = append(metas, em)
	}

	return EntriesFastSummary{
		Entries:     metas,
		LedgerHead:  LedgerHead(entries),
		LegacyHead:  digest(nil),
		TempResidue: tempCount,
		FromCache:   fromCache,
	}, nil
}
