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
	Seal              string            `json:"sl,omitempty"`
	EOpDigest         string            `json:"eo,omitempty"`
	ContentDigest     string            `json:"cd,omitempty"`
	RelPath           string            `json:"p"`
	RecordSHA256      string            `json:"sha"`
	Kind              string            `json:"k"`
	Topic             string            `json:"tp"`
	SubjectKey        string            `json:"sk,omitempty"`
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

// FoldEntriesMeta delegates EntryMeta folding to FoldEntriesV4 so doctor/status
// diagnostics share the exact same single folding source of truth (T2).
func FoldEntriesMeta(entries []EntryMeta) FoldResult {
	v4 := make([]EntryV4, len(entries))
	for i, m := range entries {
		seal := m.Seal
		if seal == "" && m.RecordSHA256 != "" {
			seal = "sha256:" + m.RecordSHA256
		}
		contentDig := m.ContentDigest
		if contentDig == "" {
			contentDig = m.RecordSHA256
		}
		v4[i] = EntryV4{
			ID:                m.ID,
			HK:                strings.TrimPrefix(m.ID, "k-"),
			Seal:              seal,
			EOpJCS:            m.EOpDigest,
			ContentHex:        m.RecordSHA256,
			ContentJCS:        contentDig,
			RelPath:           m.RelPath,
			Kind:              m.Kind,
			Topic:             m.Topic,
			SubjectKey:        m.SubjectKey,
			SourceType:        m.SourceType,
			TemporalLaw:       m.TemporalLaw,
			RecordedAt:        m.RecordedAt,
			Erased:            m.Erased,
			Supersedes:        m.Supersedes,
			AdditionalParents: m.AdditionalParents,
			Resolves:          m.Resolves,
			ConflictsWith:     m.ConflictsWith,
		}
	}
	return FoldEntriesV4(v4)
}

// SupersededEntriesFromMeta computes the superseded entry set from EntryMeta records
// by delegating directly to FoldEntriesV4 (T2).
func SupersededEntriesFromMeta(entries []EntryMeta) map[string]bool {
	return FoldEntriesMeta(entries).SupersededSet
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
			Seal:              e.Seal,
			EOpDigest:         DomainSHA256Hex("sula-bio:meta-eop@1", []byte(e.EOpJCS)),
			ContentDigest:     DomainSHA256Hex("sula-bio:meta-content@1", []byte(e.ContentJCS)),
			RelPath:           e.RelPath,
			RecordSHA256:      e.SealHex(),
			Kind:              e.Kind,
			Topic:             e.Topic,
			SubjectKey:        e.SubjectKey,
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
