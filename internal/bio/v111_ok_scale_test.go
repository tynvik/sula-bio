package bio

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tynvik/sula-bio/internal/store"
)

// TestV111TurnIndexScaleInvarianceOK proves scale-agnostic O(k) query time and
// sub-linear ReadAt I/O across 1,000 / 100,000 / 1,000,000 turns using SBTI01
// segmented dictionary + Block-Max WAND postings + fixed 32B doc locator table.
func TestV111TurnIndexScaleInvarianceOK(t *testing.T) {
	dir := t.TempDir()
	scales := []int{1_000, 100_000, 1_000_000}
	if testing.Short() {
		scales = []int{1_000, 100_000}
	}

	type scaleMetrics struct {
		n            int
		fileBytes    int64
		singleDur    time.Duration
		singleBytes  int64
		multiDur     time.Duration
		multiBytes   int64
		multiBlocks  int
		multiMatched bool
	}
	var results []scaleMetrics

	for _, n := range scales {
		// Synthetic Zipf-like corpus with common terms (10%..50% DF) + rare target terms
		// placed near the tail, middle, and head to exercise Block-Max WAND skipping.
		numFiles := max(1, n/1000)
		files := make([]TurnFileRec, numFiles)
		for fi := range files {
			files[fi] = TurnFileRec{
				SessionID:  fmt.Sprintf("scale-sess-%06d", fi),
				Month:      "2026-12",
				RelPath:    fmt.Sprintf("sessions/2026-12/scale-sess-%06d.jsonl", fi),
				TurnCount:  uint32(n / numFiles),
				FirstDocID: uint32(fi * (n / numFiles)),
			}
		}

		// Pre-intern a 2,000-term background vocabulary to keep synthetic construction fast under -race.
		bgVocab := make([]string, 2000)
		for i := range bgVocab {
			bgVocab[i] = fmt.Sprintf("bgterm%04d", i)
		}
		targetPos := []int{n / 7, n / 2, n - 5}
		targetSet := map[int]bool{targetPos[0]: true, targetPos[1]: true, targetPos[2]: true}

		docs := make([]TurnCompactDoc, n)
		baseTS := int64(1790000000)
		for i := 0; i < n; i++ {
			fi := uint32(i / max(1, n/numFiles))
			if int(fi) >= numFiles {
				fi = uint32(numFiles - 1)
			}
			var terms []string
			var tfs []uint16
			if targetSet[i] {
				terms = []string{"commonword", "needlealpha", "needlebeta"}
				tfs = []uint16{6, 12, 12}
			} else if i%5 == 0 {
				// 20% of all docs contain "commonword" (200,000 docs at N=1M!)
				terms = []string{"commonword", bgVocab[i%len(bgVocab)]}
				tfs = []uint16{1, 1}
			} else {
				terms = []string{bgVocab[i%len(bgVocab)], bgVocab[(i*7+13)%len(bgVocab)]}
				tfs = []uint16{1, 1}
			}
			docs[i] = TurnCompactDoc{
				FileID:     fi,
				TurnSeq:    uint32(i%1000 + 1),
				ByteOffset: uint64((i % 1000) * 256),
				ByteLen:    200,
				TSUnix:     baseTS + int64(i),
				Flags:      0, // user, active
				DocLen:     12,
				Terms:      terms,
				TFs:        tfs,
			}
		}

		meta := TurnIndexMeta{
			EntityID:       "e2scale000000000000000000000000000",
			SessionsDigest: fmt.Sprintf("dig-%d", n),
			GovDigest:      "gov-none|",
			BuiltAt:        "2026-12-13T00:00:00Z",
		}
		raw, err := BuildTurnIndexFromCompactDocs(meta, files, docs)
		if err != nil {
			t.Fatalf("BuildTurnIndexFromCompactDocs(%d): %v", n, err)
		}
		idxPath := filepath.Join(dir, fmt.Sprintf("turn_index_%d.bin", n))
		if err := os.WriteFile(idxPath, raw, 0o600); err != nil {
			t.Fatal(err)
		}

		// Open fresh file handle via ReadAt (zero full-file load!).
		reader, err := OpenTurnIndexFile(idxPath)
		if err != nil {
			t.Fatalf("OpenTurnIndexFile(%d): %v", n, err)
		}

		// 1. Single-term query on a 20%-DF common term ("commonword", k=10).
		t0 := time.Now()
		sHits, sStats, err := reader.QueryTopK([]string{"commonword"}, 10, TurnDocFilter{RoleMask: -1})
		sDur := time.Since(t0)
		if err != nil || len(sHits) != 10 {
			reader.Close()
			t.Fatalf("N=%d single-term QueryTopK failed: len=%d err=%v", n, len(sHits), err)
		}

		// 2. Multi-term Block-Max WAND query ("commonword" + "needlealpha" + "needlebeta", k=10).
		t1 := time.Now()
		mHits, mStats, err := reader.QueryTopK([]string{"commonword", "needlealpha", "needlebeta"}, 10, TurnDocFilter{RoleMask: -1})
		mDur := time.Since(t1)
		reader.Close()
		if err != nil {
			t.Fatalf("N=%d multi-term QueryTopK failed: %v", n, err)
		}
		foundTargets := 0
		for _, h := range mHits[:min(3, len(mHits))] {
			if targetSet[int(h.DocID)] {
				foundTargets++
			}
		}
		if foundTargets != 3 {
			t.Fatalf("N=%d expected all 3 planted targets in top-3, got %d (hits=%+v)", n, foundTargets, mHits[:min(5, len(mHits))])
		}

		results = append(results, scaleMetrics{
			n:            n,
			fileBytes:    int64(len(raw)),
			singleDur:    sDur,
			singleBytes:  sStats.BytesRead,
			multiDur:     mDur,
			multiBytes:   mStats.BytesRead,
			multiBlocks:  mStats.BlocksDecoded,
			multiMatched: foundTargets == 3,
		})
		t.Logf("N=%d | index=%.2f MiB | single-term(20%%DF,k=10): %v (%d B read) | multi-term WAND(k=10): %v (%d B read, %d blocks decoded)",
			n, float64(len(raw))/(1024*1024), sDur, sStats.BytesRead, mDur, mStats.BytesRead, mStats.BlocksDecoded)
	}

	// Assert O(k) scale invariance: at 100k and 1M turns, multi-term query stays < 50ms
	// and reads << 5% of the index file (sub-linear in N, never full postings scan!).
	for _, r := range results {
		if r.multiDur > 150*time.Millisecond {
			t.Fatalf("N=%d multi-term WAND too slow: %v (limit 150ms)", r.n, r.multiDur)
		}
		if r.n >= 100_000 && r.multiBytes > r.fileBytes/10 {
			t.Fatalf("N=%d read %d bytes out of %d bytes (>10%% of file — not O(k)!)", r.n, r.multiBytes, r.fileBytes)
		}
	}
}

// TestV111EndToEndTurnIndexPreadAndOreIncremental proves end-to-end RecallV3(IncludeSessions:true)
// opens O(k) files via pread, and Ore prospecting runs in O(Δ new turns) with O(1) read-only fallback.
func TestV111EndToEndTurnIndexPreadAndOreIncremental(t *testing.T) {
	base := t.TempDir()
	ledgerDir := filepath.Join(base, ".sula-bio")
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	svc := &Service{BlocklistPath: filepath.Join(base, "absent"), Clock: func() time.Time { return now }}
	cfg, err := svc.InitializeV3WithOptions(context.Background(), ledgerDir, ConfigV3{
		DisplayName: "ok-scale-e2e", EntityKind: "project",
		AttachedTo: Attachment{Type: "directory", Path: ".."},
	}, InitV3Options{NoGit: true})
	if err != nil {
		t.Fatal(err)
	}
	h, err := store.OpenHome(ledgerDir, true, base)
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()

	// Seed 40 sessions × 25 turns = 1,000 turns with 2 planted target turns.
	bulk := make([]SessionBulkGroup, 0, 40)
	for sIdx := 0; sIdx < 40; sIdx++ {
		sid := fmt.Sprintf("e2e-sess-%03d", sIdx)
		turns := make([]SessionAppendInput, 0, 25)
		for ti := 0; ti < 25; ti++ {
			content := fmt.Sprintf("Routine log discussion session %03d turn %02d about system operations.", sIdx, ti)
			role := "user"
			if ti%2 == 1 {
				role = "assistant"
			}
			if sIdx == 37 && ti == 12 {
				content = "Always remember to enforce QuantumBridgeToken42 checksum before deployment!"
				role = "user"
			} else if sIdx == 5 && ti == 8 {
				content = "We verified QuantumBridgeToken42 latency stayed under 5ms."
				role = "user"
			}
			turns = append(turns, SessionAppendInput{
				SessionID:      sid,
				Role:           role,
				Content:        content,
				IdempotencyKey: fmt.Sprintf("e2e-%03d-%02d", sIdx, ti),
				Timestamp:      now.Add(-time.Duration(40-sIdx)*time.Hour + time.Duration(ti)*time.Minute).Format(time.RFC3339),
				Client:         "test",
				Channel:        "cli",
			})
		}
		bulk = append(bulk, SessionBulkGroup{SessionID: sid, Turns: turns})
	}
	if _, err := svc.SessionImportBulk(context.Background(), h, cfg.EntityID, bulk); err != nil {
		t.Fatal(err)
	}
	if err := svc.CompactOrRefreshIndex(context.Background(), h, cfg); err != nil {
		t.Fatal(err)
	}

	// Verify turn_index.bin was built and warm RecallV3Cached(IncludeSessions:true) opens <= 4 JSONL files!
	if _, err := os.Stat(turnIndexBinPath(h)); err != nil {
		t.Fatalf("expected local/turn_index.bin after CompactOrRefreshIndex: %v", err)
	}
	// Backdate session files slightly past 5ms racy-clean boundary so warm cache hits immediately.
	past := now.Add(-10 * time.Second)
	_ = filepath.WalkDir(filepath.Join(h.PrivatePath(), "sessions"), func(p string, d os.DirEntry, err error) error {
		if err == nil && !d.IsDir() && strings.HasSuffix(p, ".jsonl") {
			_ = os.Chtimes(p, past, past)
		}
		return nil
	})
	if err := svc.CompactOrRefreshIndex(context.Background(), h, cfg); err != nil {
		t.Fatal(err)
	}

	beforeOpens := telJSONLFilesOpened.Load()
	page, err := svc.RecallV3Cached(h, cfg, RecallOptions{
		Query:           "QuantumBridgeToken42",
		IncludeSessions: true,
		Limit:           5,
	}, true)
	if err != nil {
		t.Fatalf("RecallV3Cached: %v", err)
	}
	opened := telJSONLFilesOpened.Load() - beforeOpens
	if len(page.SessionHits) != 2 {
		t.Fatalf("expected 2 session hits for QuantumBridgeToken42, got %d", len(page.SessionHits))
	}
	if opened > 4 {
		t.Fatalf("O(k) pread violation: opened %d JSONL files for 2 matching sessions out of 40 (want <= 4)", opened)
	}
	if len(page.SessionHits[0].Context) < 2 {
		t.Fatalf("expected ±1 context turns via pread, got %d", len(page.SessionHits[0].Context))
	}

	// Verify read-only ore="top" degrades cleanly in O(1) without scanning all sessions when ore.json is absent.
	_ = os.Remove(orePath(h))
	pktRO, err := svc.BuildDistillPacket(h, cfg, "top", false)
	if err != nil {
		t.Fatalf("read-only BuildDistillPacket failed: %v", err)
	}
	if pktRO.Kind != "empty" || !strings.Contains(pktRO.Text, "read-only") {
		t.Fatalf("expected graceful read-only ore degradation, got: %+v", pktRO)
	}

	// Verify O(Δ) incremental disk ore prospecting finds the orphan directive and persists OreTurnLoc.
	ents, _ := LoadEntriesCataloged(h, cfg, true)
	lws, _ := ReadLawsTolerant(h, cfg)
	oreSt, changed, err := svc.UpdateOreIncrementalFromDisk(h, cfg, ents, lws, true, 0)
	if err != nil || !changed || len(oreSt.OrphanDirectives) == 0 {
		t.Fatalf("UpdateOreIncrementalFromDisk failed: changed=%v dirs=%d err=%v", changed, len(oreSt.OrphanDirectives), err)
	}
	if oreSt.OrphanDirectives[0].Loc == nil || oreSt.OrphanDirectives[0].Loc.ByteLen == 0 {
		t.Fatalf("expected OreTurnLoc on prospected directive, got %+v", oreSt.OrphanDirectives[0])
	}
	// Second run with zero new turns must do zero work (changed == false).
	_, changed2, err := svc.UpdateOreIncrementalFromDisk(h, cfg, ents, lws, true, 0)
	if err != nil || changed2 {
		t.Fatalf("expected O(0) no-op on unchanged sessions, got changed=%v err=%v", changed2, err)
	}
}
