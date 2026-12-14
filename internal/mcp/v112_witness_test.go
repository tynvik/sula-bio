package mcp

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tynvik/sula-bio/internal/bio"
	"github.com/tynvik/sula-bio/internal/capture"
	"github.com/tynvik/sula-bio/internal/route"
	"github.com/tynvik/sula-bio/internal/store"
)

func TestV112MCPLiveWitnessDetectsSilentCaptureOutage(t *testing.T) {
	e := setup(t)
	cfgDir := filepath.Join(e.config, "sula-bio")
	dataDir := filepath.Join(e.base, "sula-data")
	os.MkdirAll(cfgDir, 0o700)
	os.MkdirAll(dataDir, 0o700)

	t0 := time.Date(2026, 12, 14, 8, 0, 0, 0, time.UTC)
	curNow := t0
	e.svc.Clock = func() time.Time { return curNow }

	eng := e.engine(t, route.Core)
	eng.HostConfigDir = cfgDir
	eng.HostDataDir = dataDir
	eng.WitnessEnabled = true
	eng.SetWitnessClient("novel-future-cli")

	ledgerDir := filepath.Join(e.project, ".sula-bio")
	writesBefore := store.WriteCount()
	treeBefore := tree(t, ledgerDir)

	// 1. Perform 3 read calls at t0 (hits witness threshold: 1 session with calls >= 3).
	for i := 0; i < 3; i++ {
		if _, err := eng.Call(context.Background(), "bio_laws", json.RawMessage(`{"entity":"@here"}`)); err != nil {
			t.Fatalf("call %d: %v", i+1, err)
		}
	}
	// Verify read-purity invariant: 0 store.WriteCount delta and 0 mutations in ledgerDir!
	if delta := store.WriteCount() - writesBefore; delta != 0 {
		t.Fatalf("witness logging violated store.WriteCount zero-write invariant: delta=%d", delta)
	}
	if treeAfter := tree(t, ledgerDir); treeAfter != treeBefore {
		t.Fatalf("witness logging mutated ledgerDir!\nbefore:\n%s\nafter:\n%s", treeBefore, treeAfter)
	}

	// 2. Inside 2h grace window (t0 + 1h): bio_describe MUST NOT alarm!
	curNow = t0.Add(1 * time.Hour)
	desc1, err := eng.Call(context.Background(), "bio_describe", json.RawMessage(`{"entity":"@here"}`))
	if err != nil {
		t.Fatalf("bio_describe at +1h: %v", err)
	}
	if strings.Contains(desc1.(string), bio.WarnCaptureHealth) {
		t.Fatalf("unexpected W_CAPTURE_HEALTH inside 2h grace window:\n%s", desc1.(string))
	}

	// 3. Past 2h grace window (t0 + 3h) with 0 captured turns in sessions/:
	//    bio_describe line 1 MUST immediately surface W_CAPTURE_HEALTH naming "novel-future-cli"!
	curNow = t0.Add(3 * time.Hour)
	desc2, err := eng.Call(context.Background(), "bio_describe", json.RawMessage(`{"entity":"@here"}`))
	if err != nil {
		t.Fatalf("bio_describe at +3h: %v", err)
	}
	line1 := strings.SplitN(desc2.(string), "\n", 2)[0]
	if !strings.Contains(line1, bio.WarnCaptureHealth) || !strings.Contains(line1, "novel-future-cli") || !strings.Contains(line1, "harvest --discover") {
		t.Fatalf("expected W_CAPTURE_HEALTH naming novel-future-cli on line 1 of bio_describe, got:\n%s", line1)
	}

	// 4. Ingest a matching session turn via universal `ingest --hook auto` at t0 + 3h -> alarm clears immediately!
	directTurn := fmt.Sprintf(`{"role":"user","cwd":%q,"timestamp":%q,"content":"Recovered silent capture outage via universal hook auto."}`+"\n",
		e.project, curNow.Format(time.RFC3339))
	hRep, err := capture.IngestHook(context.Background(), e.svc, "auto", strings.NewReader(directTurn), capture.HarvestOptions{
		UserHome:       e.home,
		HostConfigDir:  cfgDir,
		HostDataDir:    dataDir,
		ExtraLedgers:   []string{ledgerDir},
		ExtraWorkspace: []string{e.project},
		Now:            func() time.Time { return curNow },
	})
	if err != nil || hRep.TurnsAppended != 1 {
		t.Fatalf("IngestHook auto recovery failed: err=%v rep=%+v", err, hRep)
	}

	desc3, err := eng.Call(context.Background(), "bio_describe", json.RawMessage(`{"entity":"@here"}`))
	if err != nil {
		t.Fatalf("bio_describe after recovery: %v", err)
	}
	if strings.Contains(desc3.(string), bio.WarnCaptureHealth) {
		t.Fatalf("expected W_CAPTURE_HEALTH to clear after capturing session turns, still got:\n%s", desc3.(string))
	}
}
