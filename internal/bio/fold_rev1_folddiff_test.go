//go:build folddiff

package bio

import (
	"testing"
	"time"
)

func TestCompareFoldRev1To2AllAttributionClassesZeroUnattributed(t *testing.T) {
	now := time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)
	salt := []byte("0123456789abcdef0123456789abcdef")

	// Construct a fixture exercising:
	// 1. concept.alias.database.password <-> db.pw causing:
	//    - revived_state (a1 was shadow-folded under b1 in rev1, revived as head in rev2)
	//    - due_removed (a1 and a2 share db.pw; b1 was latest in rev1 under different key so a1 wasn't strictly dismissed,
	//                   in rev2 a2 becomes head of db.pw and strictly dismisses a1!)
	// 2. historical key_by="canon" with key_given="db.pw" -> subject_key="database.password"
	ca := sb3StateEntry("k-fd-ca", "concept.alias.database.password", "given", "",
		"Alias database.password", "alias: db.pw\n", "2026-01-01T00:00:00Z")

	a1 := sb3StateEntry("k-fd-a1", "db.pw", "given", "", "db.pw = v1", "v1", "2026-01-02T00:00:00Z")
	a1.ReviewAt = "2026-03-02"
	a2 := sb3StateEntry("k-fd-a2", "db.pw", "given", "", "db.pw = v2", "v2", "2026-01-03T00:00:00Z")
	b1 := sb3StateEntry("k-fd-b1", "database.password", "given", "", "database.password = v3", "v3", "2026-01-04T00:00:00Z")

	// Clean unrelated slot: must produce zero diff and zero unattributed.
	clean1 := sb3StateEntry("k-fd-c1", "ops.port", "given", "", "ops.port = 8080", "8080", "2026-01-01T00:00:00Z")
	clean2 := sb3StateEntry("k-fd-c2", "ops.port", "given", "", "ops.port = 9090", "9090", "2026-01-02T00:00:00Z")

	rep := CompareFoldRev1To2("/fake/root", "e2bbbbbbbbbbbbbbbbbbbbbbbbbb",
		[]EntryV4{ca, a1, a2, b1, clean1, clean2}, false, now, salt)

	if !rep.KeyedRefinementOK {
		t.Fatalf("expected P1 keyed_refinement_ok=true, got false: %+v", rep)
	}
	if rep.Diff.Unattributed != 0 {
		t.Fatalf("expected unattributed==0, got %d: %+v", rep.Diff.Unattributed, rep)
	}
	if rep.RemovedEdges.Concept == 0 {
		t.Fatalf("expected removed concept edges > 0, got %+v", rep.RemovedEdges)
	}
	if rep.Diff.RevivedState == 0 {
		t.Fatalf("expected revived_state > 0 (a2 revived after split from b1), got %+v", rep.Diff)
	}
	if rep.Diff.DueRemoved == 0 {
		t.Fatalf("expected due_removed > 0 (a1 strictly dismissed by a2 in rev2), got %+v", rep.Diff)
	}
}
