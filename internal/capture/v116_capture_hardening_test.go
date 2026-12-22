package capture

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tynvik/sula-bio/internal/bio"
	"github.com/tynvik/sula-bio/internal/route"
	"github.com/tynvik/sula-bio/internal/store"
)

func TestV116DarwinTCCAndVolumesLexicalGuard(t *testing.T) {
	home := "/Users/example"
	cases := []struct {
		goos string
		path string
		want bool
	}{
		{"darwin", "/Users/example/Documents/notes/a.md", true},
		{"darwin", "/Users/example/Desktop/draft.txt", true},
		{"darwin", "/Users/example/Downloads/archive.zip", true},
		{"darwin", "/Users/example/.Trash/old", true},
		{"darwin", "/Users/example/Library/Mail/V10", true},
		{"darwin", "/Volumes/ExternalUSB/repo", true},
		{"darwin", "/Network/Server/share", true},
		{"darwin", "/Users/example/Projects/sula-bio", false},
		{"linux", "/Users/example/Documents/notes/a.md", false},
		{"linux", "/Volumes/ExternalUSB/repo", false},
	}
	for _, tc := range cases {
		got := store.IsDarwinRestrictedOrExternalPathForOS(tc.goos, tc.path, home)
		if got != tc.want {
			t.Fatalf("IsDarwinRestrictedOrExternalPathForOS(%q, %q) = %v, want %v", tc.goos, tc.path, got, tc.want)
		}
	}

	// Verify explicit links.json entry under a guarded path still resolves purely lexically in memory.
	// Canonicalize temp root (outside guarded subtree) so Windows 8.3 short paths (RUNNER~1)
	// and macOS /var -> /private/var symlinks match consistently while docsSub stays uncreated.
	base := store.CanonicalPath(t.TempDir())
	fakeHome := filepath.Join(base, "home")
	docsSub := filepath.Join(fakeHome, "Documents", "linked-work")
	projDir := filepath.Join(base, "target-proj")
	os.MkdirAll(projDir, 0o700)
	svc := &bio.Service{BlocklistPath: filepath.Join(base, "absent")}
	cfg, err := svc.InitializeV3(context.Background(), filepath.Join(projDir, ".sula-bio"), bio.ConfigV3{
		DisplayName: "target-proj", EntityKind: "project", LocalAttachment: true,
		AttachedTo: bio.Attachment{Type: "path", Path: ".."}, Policy: bio.DefaultPolicy(),
	}, true)
	if err != nil {
		t.Fatal(err)
	}
	cfgDir := filepath.Join(base, "cfg")
	os.MkdirAll(cfgDir, 0o700)
	toID := cfg.EntityID
	// Use lexical hash directly (without creating docsSub on disk!) to prove zero-syscall lexical matching.
	hl := route.HostLink{
		At:    docsSub,
		Hash:  store.PathMatchHashFromCanon(store.LexicalPath(docsSub)),
		Scope: route.LinkScopeTree,
		To:    &toID,
		Home:  filepath.Join(projDir, ".sula-bio"),
	}
	cat := DiscoverEntities(DiscoverOptions{
		UserHome:      fakeHome,
		HostConfigDir: cfgDir,
		HostDataDir:   filepath.Join(base, "data"),
		ExtraLedgers:  []string{filepath.Join(projDir, ".sula-bio")},
	})
	cat.HostLinks = append(cat.HostLinks, hl)
	dec := cat.ScoreTurn(TurnV1{
		Client: "test", ConversationID: "c1", TurnIndex: 1, Role: "user",
		CWD: filepath.Join(docsSub, "subdir"), ContentParts: []ContentPart{{Type: "text", Text: "hello"}},
	})
	if len(dec.Matched) != 1 || dec.Matched[0].Entity.EntityID != cfg.EntityID {
		t.Fatalf("expected pure-lexical links.json match under TCC subtree, got %+v", dec)
	}
}

func TestV116ReattributeResumablePurgeManualAssignProtectionAndSpoolHygiene(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)
	base := t.TempDir()
	home := filepath.Join(base, "home")
	cfgDir := filepath.Join(base, "cfg")
	dataDir := filepath.Join(base, "data")
	os.MkdirAll(home, 0o700)
	os.MkdirAll(cfgDir, 0o700)
	os.MkdirAll(dataDir, 0o700)

	svc := &bio.Service{BlocklistPath: filepath.Join(base, "absent"), Clock: func() time.Time { return now }}
	dirA := filepath.Join(base, "proj-a")
	dirB := filepath.Join(base, "proj-b")
	os.MkdirAll(dirA, 0o700)
	os.MkdirAll(dirB, 0o700)
	cfgA, err := svc.InitializeV3(ctx, filepath.Join(dirA, ".sula-bio"), bio.ConfigV3{
		DisplayName: "proj-a", EntityKind: "project", LocalAttachment: true,
		AttachedTo: bio.Attachment{Type: "path", Path: ".."}, Policy: bio.DefaultPolicy(),
	}, true)
	if err != nil {
		t.Fatal(err)
	}
	cfgB, err := svc.InitializeV3(ctx, filepath.Join(dirB, ".sula-bio"), bio.ConfigV3{
		DisplayName: "proj-b", EntityKind: "project", LocalAttachment: true,
		AttachedTo: bio.Attachment{Type: "path", Path: ".."}, Policy: bio.DefaultPolicy(),
	}, true)
	if err != nil {
		t.Fatal(err)
	}

	sp, err := ResolveSpoolPaths(dataDir, home)
	if err != nil {
		t.Fatal(err)
	}
	cat := DiscoverEntities(DiscoverOptions{
		UserHome:      home,
		HostConfigDir: cfgDir,
		HostDataDir:   dataDir,
		ExtraLedgers:  []string{filepath.Join(dirA, ".sula-bio"), filepath.Join(dirB, ".sula-bio")},
	})

	loadSpoolByRef := func(ref string) SpoolRecord {
		t.Helper()
		recs, err := loadSpoolRecordsByRefs(sp, []string{ref})
		if err != nil || len(recs) != 1 {
			t.Fatalf("loadSpoolRecordsByRefs(%s): len=%d err=%v", ref, len(recs), err)
		}
		return recs[0]
	}

	// 1. Project a turn into proj-a, then simulate an interrupted reattribute that staged
	//    pending_reattribute_purges.json BEFORE Phase 3 ran -> next Reattribute MUST complete purge with 0 orphans!
	rec1 := SpoolRecord{
		Format:    SpoolRecordFormat,
		SpoolRef:  "ref-interrupt-1",
		SpooledAt: now.Format(time.RFC3339),
		Status:    SpoolStatusPending,
		Turn: TurnV1{
			Format: TurnV1Format, Client: "test", ConversationID: "conv-int", TurnIndex: 1,
			Role: "user", TS: now.Format(time.RFC3339), CWD: dirA, ContentParts: []ContentPart{{Type: "text", Text: "orphan check turn"}},
		},
	}
	if err := SaveSpoolRecord(sp, rec1); err != nil {
		t.Fatal(err)
	}
	if _, err := AttributeSpool(ctx, svc, sp, cat, now, false); err != nil {
		t.Fatal(err)
	}
	loaded1 := loadSpoolByRef(rec1.SpoolRef)
	oldTID := loaded1.ProjectedEntities[cfgA.EntityID]
	if oldTID == "" {
		t.Fatalf("expected turn projected into proj-a: %+v", loaded1.ProjectedEntities)
	}
	// Simulate crash mid-reattribute: projected_entities cleared, but pending_reattribute_purges.json persisted.
	if err := savePendingReattributePurges(sp, map[string][]string{cfgA.EntityID: {oldTID}}); err != nil {
		t.Fatal(err)
	}
	delete(loaded1.ProjectedEntities, cfgA.EntityID)
	loaded1.PendingPurgeEntities = map[string]string{cfgA.EntityID: oldTID}
	loaded1.Turn.CWD = dirB
	loaded1.PathProof = nil
	if err := SaveSpoolRecord(sp, loaded1); err != nil {
		t.Fatal(err)
	}

	// Resume reattribute -> MUST purge oldTID from proj-a AND clear pending_reattribute_purges.json!
	rep, err := Reattribute(ctx, svc, sp, cat, now, false)
	if err != nil {
		t.Fatalf("resumed Reattribute: %v", err)
	}
	if rep.PurgedProjections < 1 {
		t.Fatalf("expected resumed reattribute to purge >= 1 pending orphan, got %+v", rep)
	}
	if pend := loadPendingReattributePurges(sp); len(pend) != 0 {
		t.Fatalf("expected pending_reattribute_purges.json cleared after success, got %+v", pend)
	}
	hA, err := store.OpenHome(filepath.Join(dirA, ".sula-bio"), false, home)
	if err != nil {
		t.Fatal(err)
	}
	sessionsA, _ := bio.LoadAllSessions(hA, cfgA)
	hA.Close()
	for _, ps := range sessionsA {
		for _, tr := range ps.Turns {
			if tr.TurnID == oldTID && !tr.Erased {
				t.Fatalf("orphan turn %s survived in proj-a after resumed reattribute!", oldTID)
			}
		}
	}

	// 2. Manual `spool assign` protection: regular Reattribute preserves manual assignment,
	//    while --reset-manual overrides it!
	unownedDir := filepath.Join(base, "unowned-dir")
	os.MkdirAll(unownedDir, 0o700)
	recManual := SpoolRecord{
		Format:    SpoolRecordFormat,
		SpoolRef:  "ref-manual-1",
		SpooledAt: now.Format(time.RFC3339),
		Status:    SpoolStatusUnresolved,
		Turn: TurnV1{
			Format: TurnV1Format, Client: "test", ConversationID: "conv-man", TurnIndex: 1,
			Role: "user", TS: now.Format(time.RFC3339), CWD: unownedDir, ContentParts: []ContentPart{{Type: "text", Text: "manually assigned turn"}},
		},
	}
	if err := SaveSpoolRecord(sp, recManual); err != nil {
		t.Fatal(err)
	}
	if _, err := AssignSpoolTarget(ctx, svc, sp, cat, recManual.SpoolRef, cat.ByID[cfgB.EntityID], now, false); err != nil {
		t.Fatalf("AssignSpoolTarget: %v", err)
	}
	assignedRec := loadSpoolByRef(recManual.SpoolRef)
	if assignedRec.AssignedBy != "manual" || assignedRec.ManualEntityID != cfgB.EntityID {
		t.Fatalf("expected manual assignment marker, got %+v", assignedRec)
	}
	manTID := assignedRec.ProjectedEntities[cfgB.EntityID]

	// Regular Reattribute MUST NOT purge the manually assigned turn in proj-b!
	if _, err := Reattribute(ctx, svc, sp, cat, now, false); err != nil {
		t.Fatal(err)
	}
	hB, err := store.OpenHome(filepath.Join(dirB, ".sula-bio"), false, home)
	if err != nil {
		t.Fatal(err)
	}
	sessionsB, _ := bio.LoadAllSessions(hB, cfgB)
	hB.Close()
	foundManual := false
	for _, ps := range sessionsB {
		for _, tr := range ps.Turns {
			if tr.TurnID == manTID && !tr.Erased {
				foundManual = true
			}
		}
	}
	if !foundManual {
		t.Fatalf("regular Reattribute wiped manually assigned turn %s!", manTID)
	}

	// ReattributeWithOptions{ResetManual: true} DOES re-evaluate and purge it.
	repReset, err := ReattributeWithOptions(ctx, svc, sp, cat, now, ReattributeOptions{ResetManual: true})
	if err != nil {
		t.Fatal(err)
	}
	if repReset.PurgedProjections < 1 {
		t.Fatalf("expected --reset-manual to purge manual turn, got %+v", repReset)
	}

	// 3. P1-10: Re-harvesting an erased turn into AttributeSpool MUST immediately delete the spool record!
	recErased := SpoolRecord{
		Format:    SpoolRecordFormat,
		SpoolRef:  "ref-erased-reharvest",
		SpooledAt: now.Format(time.RFC3339),
		Status:    SpoolStatusPending,
		Turn: TurnV1{
			Format: TurnV1Format, Client: "test", ConversationID: "conv-int", TurnIndex: 1,
			Role: "user", TS: now.Format(time.RFC3339), CWD: dirA, ContentParts: []ContentPart{{Type: "text", Text: "reharvested erased secret"}},
		},
	}
	if err := SaveSpoolRecord(sp, recErased); err != nil {
		t.Fatal(err)
	}
	if _, err := AttributeSpool(ctx, svc, sp, cat, now, false); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(sp.Records, recErased.SpoolRef+".json")); !os.IsNotExist(err) {
		t.Fatalf("P1-10: re-harvested E_ERASED spool record was not scrubbed from disk!")
	}

	// 4. P2-13: PruneSpool MUST prune >90d SpoolStatusPending records.
	oldRec := SpoolRecord{
		Format:    SpoolRecordFormat,
		SpoolRef:  "ref-old-pending",
		SpooledAt: now.Add(-100 * 24 * time.Hour).Format(time.RFC3339),
		Status:    SpoolStatusPending,
		Turn: TurnV1{
			Format: TurnV1Format, Client: "test", ConversationID: "conv-old", TurnIndex: 1,
			Role: "user", TS: now.Add(-100 * 24 * time.Hour).Format(time.RFC3339), ContentParts: []ContentPart{{Type: "text", Text: "stale pending"}},
		},
	}
	if err := SaveSpoolRecord(sp, oldRec); err != nil {
		t.Fatal(err)
	}
	pRep, err := PruneSpool(sp, now, false)
	if err != nil {
		t.Fatal(err)
	}
	if pRep.PrunedUnattributed < 1 {
		t.Fatalf("P2-13: expected >90d pending record pruned, got %+v", pRep)
	}

	// 5. P3-07: shellSingleQuote escapes embedded single quotes.
	if q := shellSingleQuote("/tmp/it's here"); q != `'/tmp/it'\''s here'` || !strings.Contains(q, `'\''`) {
		t.Fatalf("P3-07: shellSingleQuote failed: %q", q)
	}
}
