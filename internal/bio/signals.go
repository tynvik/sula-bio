package bio

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/tynvik/sula-bio/internal/store"
)

const (
	// SignalV1Format is the Standard 1.0 decoupled telemetry JSONL record format (SPEC-1.0 §5.7).
	SignalV1Format = "sula-bio/signal@1"
)

// SignalInput represents one incoming telemetry sample for `signal ingest`.
type SignalInput struct {
	Source     string          `json:"source"`
	Key        string          `json:"key"`
	Value      json.RawMessage `json:"value"`
	Unit       string          `json:"unit,omitempty"`
	ObservedAt string          `json:"observed_at"`
	Seq        uint64          `json:"seq"`
	IsMeasured bool            `json:"is_measured,omitempty"`
}

// SignalRecord is one canonical JSONL line under .sula-bio/signals/<source>/<YYYY-MM>.jsonl.
type SignalRecord struct {
	Format     string `json:"format"`
	IsMeasured bool   `json:"is_measured,omitempty"`
	Key        string `json:"key"`
	ObservedAt string `json:"observed_at"`
	Seq        uint64 `json:"seq"`
	Source     string `json:"source"`
	Unit       string `json:"unit,omitempty"`
	Value      any    `json:"value"`
}

// SignalIngestReceipt reports one ingested signal sample and whether it promoted
// to a canonical entry@4 state transition.
type SignalIngestReceipt struct {
	Receipt
	SignalFile string `json:"signal_file"`
	Promoted   bool   `json:"promoted"`
}

// IngestSignals appends raw sula-bio/signal@1 telemetry records to
// .sula-bio/signals/<source>/<YYYY-MM>.jsonl and promotes ONLY debounced
// significant state transitions into canonical entry@4 records
// (source_type: "signal", provenance: "signal:transition") per SPEC-1.0 §5.7.
func (s *Service) IngestSignals(ctx context.Context, h *store.Home, expected string, batch []SignalInput) ([]Receipt, error) {
	if len(batch) < 1 || len(batch) > 100 {
		return nil, fail(ErrBudget, "signal batch must contain 1 to 100 items")
	}
	if _, err := CheckWriteIdentity(h, expected); err != nil {
		return nil, err
	}
	policy, err := s.PolicyFor(h)
	if err != nil {
		return nil, err
	}

	receipts := make([]Receipt, 0, len(batch))
	err = h.Update(ctx, func(tx *store.Tx) error {
		cfg, err := CheckWriteIdentity(h, expected)
		if err != nil {
			return err
		}
		if err := tx.EnsureDir("signals"); err != nil {
			return err
		}

		// Track last known canonical value per (source, key) for debounced transition detection
		// and exact per-(source, key, seq) idempotency history.
		lastVal := make(map[string]string)
		lastSeq := make(map[string]uint64)
		seenSeqVal := make(map[string]string)
		loadedSources := make(map[string]bool)

		loadSourceHistory := func(source string) {
			if loadedSources[source] {
				return
			}
			loadedSources[source] = true
			srcDir := path.Join("signals", source)
			files, rErr := readShard(h.Root(), srcDir)
			if rErr != nil {
				return
			}
			for _, f := range files {
				if f.IsDir() || !strings.HasSuffix(f.Name(), ".jsonl") {
					continue
				}
				raw, rErr := store.ReadRegularBounded(h.Root(), path.Join(srcDir, f.Name()), 32<<20)
				if rErr != nil {
					continue
				}
				sc := bufio.NewScanner(bytes.NewReader(raw))
				sc.Buffer(make([]byte, 32*1024), 1<<20)
				for sc.Scan() {
					var rec map[string]any
					if json.Unmarshal(sc.Bytes(), &rec) != nil {
						continue
					}
					k := stringField(rec, "key")
					if k == "" {
						continue
					}
					valStr := ""
					if vBytes, err := json.Marshal(rec["value"]); err == nil {
						valStr = string(vBytes)
						lastVal[source+":"+k] = valStr
					}
					if seqF, ok := rec["seq"].(float64); ok {
						u := uint64(seqF)
						if u > lastSeq[source+":"+k] {
							lastSeq[source+":"+k] = u
						}
						seenSeqVal[fmt.Sprintf("%s:%s:%d", source, k, u)] = valStr
					}
				}
			}
		}

		route := recordRoute{namespace: "signal", channel: "signal-ingest", tier: "l0", adapter: "signal@1"}
		now := s.now()

		for _, item := range batch {
			if !subjectPattern.MatchString(item.Source) || strings.Contains(item.Source, "/") ||
				!subjectPattern.MatchString(item.Key) ||
				(item.Unit != "" && !singleLine(item.Unit, 32)) ||
				len(item.Value) > 1024 || !utf8.Valid(item.Value) || !json.Valid(item.Value) {
				return fail(ErrInvalidRequest, "invalid signal record")
			}
			obsAt := item.ObservedAt
			if obsAt == "" {
				obsAt = now.Format(time.RFC3339)
			}
			obsTime, err := parseZonedTime(obsAt)
			if err != nil {
				return err
			}
			obsUTC := obsTime.UTC().Format(time.RFC3339)
			month := obsTime.UTC().Format("2006-01")

			loadSourceHistory(item.Source)

			// Redact string values before persisting to signals/.
			var parsedVal any
			if err := json.Unmarshal(item.Value, &parsedVal); err != nil {
				return fail(ErrInvalidRequest, "invalid signal value JSON")
			}
			if strVal, ok := parsedVal.(string); ok {
				cleanStr, _ := NormalizeInvisibleUnicode(policy.Redact(strVal).Text)
				parsedVal = cleanStr
			}
			valCanonBytes, _ := json.Marshal(parsedVal)
			valCanon := string(valCanonBytes)

			idemKey := item.Source + ":" + item.Key + ":" + strconv.FormatUint(item.Seq, 10)
			if prevSeen, seen := seenSeqVal[idemKey]; seen {
				if prevSeen != valCanon {
					return detail(ErrIdempotencyConflict, "signal sequence already ingested with different value", "key", idemKey)
				}
				// Idempotent replay: return existing promoted entry ID if present.
				hk := EntryKeyHashV4(cfg.EntityID, "signal", idemKey)
				if existingEntries, err := readEntriesByHK(h.Root(), hk, cfg.EntityID); err == nil && len(existingEntries) > 0 {
					receipts = append(receipts, Receipt{
						EntityID: cfg.EntityID,
						ID:       existingEntries[0].ID,
						Seal:     existingEntries[0].Seal,
						Replayed: true,
					})
				} else {
					receipts = append(receipts, Receipt{
						EntityID: cfg.EntityID,
						ID:       "signal:" + idemKey,
						Replayed: true,
					})
				}
				continue
			}

			rec := SignalRecord{
				Format:     SignalV1Format,
				Source:     item.Source,
				Key:        item.Key,
				Value:      parsedVal,
				Unit:       item.Unit,
				ObservedAt: obsUTC,
				Seq:        item.Seq,
				IsMeasured: item.IsMeasured,
			}
			lineBytes, err := canonicalJSON(rec)
			if err != nil {
				return err
			}
			lineBytes = append(lineBytes, '\n')

			srcDir := path.Join("signals", item.Source)
			if err := tx.EnsureDir(srcDir); err != nil {
				return err
			}
			sigRel := path.Join(srcDir, month+".jsonl")
			existing, rErr := store.ReadRegularBounded(h.Root(), sigRel, 32<<20)
			if rErr != nil && !errors.Is(rErr, os.ErrNotExist) {
				return rErr
			}
			updated := append(existing, lineBytes...)
			if err := tx.Replace(sigRel, updated, "signal-ingest"); err != nil {
				return err
			}
			seenSeqVal[idemKey] = valCanon

			stateKey := item.Source + ":" + item.Key
			prevVal, hadPrev := lastVal[stateKey]
			transitioned := !hadPrev || prevVal != valCanon
			lastVal[stateKey] = valCanon
			if item.Seq > lastSeq[stateKey] {
				lastSeq[stateKey] = item.Seq
			}

			if !transitioned {
				// Raw steady-state sample: recorded in signals/ only, ZERO entry@4 written!
				receipts = append(receipts, Receipt{
					EntityID: cfg.EntityID,
					ID:       "signal:" + idemKey,
					Replayed: true,
				})
				continue
			}

			// Significant state transition: promote to canonical entry@4.
			conf := "reported"
			if item.IsMeasured {
				conf = "measured"
			}
			bodyText := fmt.Sprintf("signal transition %s/%s -> %s", item.Source, item.Key, valCanon)
			if item.Unit != "" {
				bodyText += " " + item.Unit
			}
			if hadPrev {
				bodyText += fmt.Sprintf(" (previous: %s)", prevVal)
			}
			req := RecordInput{
				Kind:           "event",
				TemporalLaw:    "state",
				Topic:          "signal",
				Title:          fmt.Sprintf("%s %s = %s", item.Source, item.Key, LimitUTF8(valCanon, 80)),
				Body:           bodyText + "\n",
				SourceType:     "signal",
				Provenance:     "signal:transition",
				Confidence:     conf,
				EventTime:      EventTime{Time: obsUTC, Basis: "signal-observed-at"},
				EvidenceRefs:   []string{"signal:" + idemKey},
				IdempotencyKey: idemKey,
				SubjectKey:     "signal:" + item.Source + ":" + item.Key,
			}
			rc, err := s.writeEntryV4(h, tx, cfg, req, route, now, policy)
			if err != nil {
				return err
			}
			receipts = append(receipts, rc)
		}
		return nil
	})
	return receipts, err
}
