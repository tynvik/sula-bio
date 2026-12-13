package doctor

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/tynvik/sula-bio/internal/bio"
	"github.com/tynvik/sula-bio/internal/store"
)

func TestDoctorSessionsQuarantinePermissionsAndStatusMetrics(t *testing.T) {
	base := t.TempDir()
	proj := filepath.Join(base, "proj")
	os.MkdirAll(proj, 0o700)
	path := filepath.Join(proj, ".sula-bio")
	svc := &bio.Service{BlocklistPath: filepath.Join(base, "absent")}
	ctx := context.Background()
	cfg, err := svc.InitializeV3(ctx, path, bio.ConfigV3{
		DisplayName:     "proj-sess",
		EntityKind:      "project",
		LocalAttachment: true,
		AttachedTo:      bio.Attachment{Type: "path", Path: ".."},
	}, true)
	if err != nil {
		t.Fatal(err)
	}
	h, err := store.OpenHome(path, true, "")
	if err != nil {
		t.Fatal(err)
	}
	for i := 1; i <= 2; i++ {
		if _, err := svc.SessionAppend(ctx, h, cfg.EntityID, bio.SessionAppendInput{
			SessionID:      "sess-doc-01",
			Role:           "user",
			Content:        "session message " + string(rune('0'+i)),
			IdempotencyKey: "doc-sess-k-" + string(rune('0'+i)),
			Title:          "Doctor session test",
			Channel:        "mcp",
		}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := svc.Record(ctx, h, cfg.EntityID, bio.RecordInput{
		Kind: "decision", Topic: "architecture", Title: "Grounded decision", Body: "grounded body",
		SourceType: "told:human", EvidenceRefs: []string{"session:sess-doc-01#turn:2"}, IdempotencyKey: "doc-entry-01",
	}); err != nil {
		t.Fatal(err)
	}
	ps, err := bio.ReadSession(h.SessionsRoot(), cfg, "sess-doc-01")
	if err != nil {
		t.Fatal(err)
	}
	h.Close()

	// 1. Healthy status reports session_count, session_turn_count, grounded_entries_count.
	st, err := BuildStatus(ctx, Options{Path: path, Service: svc})
	if err != nil || st.Structure.Status != "ok" {
		t.Fatalf("status unhealthy: %+v err=%v", st.Structure, err)
	}
	if st.Maintenance.SessionCount != 1 || st.Maintenance.SessionTurnCount != 2 || st.Maintenance.GroundedEntriesCount != 1 {
		t.Fatalf("unexpected maintenance session metrics: %+v", st.Maintenance)
	}

	// 2. Permissions hard constraint: even with local_attachment=true, sessions/ MUST stay 0700/0600.
	sessFullPath := filepath.Join(h.PrivatePath(), ps.RelPath)
	os.Chmod(filepath.Join(h.PrivatePath(), "sessions"), 0o755)
	if runtime.GOOS != "windows" {
		os.Chmod(sessFullPath, 0o644)
		badPerm := Run(ctx, Options{Path: path, Service: svc})
		if badPerm.Healthy || check(badPerm, "permissions").Status != "error" {
			t.Fatalf("world-readable sessions/ must fail doctor even when local_attachment=true: %+v", check(badPerm, "permissions"))
		}
		fixedPerm := Run(ctx, Options{Path: path, Service: svc, Fix: true})
		if !fixedPerm.Healthy || check(fixedPerm, "permissions").Status != "fixed" {
			t.Fatalf("doctor --fix failed to tighten sessions/: %+v", fixedPerm.Checks)
		}
		if info, _ := os.Stat(filepath.Join(h.PrivatePath(), "sessions")); info.Mode().Perm() != 0o700 {
			t.Fatalf("sessions/ perm = %o want 0700", info.Mode().Perm())
		}
		if info, _ := os.Stat(sessFullPath); info.Mode().Perm() != 0o600 {
			t.Fatalf("session file perm = %o want 0600", info.Mode().Perm())
		}
	}

	// 3. Torn tail corruption -> doctor reports error, doctor --fix quarantines raw bytes at 0600 and truncates cleanly.
	goodBytes, _ := os.ReadFile(sessFullPath)
	torn := append(append([]byte{}, goodBytes...), []byte(`{"format":"sula-bio/session-turn@1","broken`)...)
	if err := os.WriteFile(sessFullPath, torn, 0o600); err != nil {
		t.Fatal(err)
	}
	badTail := Run(ctx, Options{Path: path, Service: svc})
	if badTail.Healthy || check(badTail, "sessions").Status != "error" {
		t.Fatalf("torn session tail not detected: %+v", check(badTail, "sessions"))
	}
	fixedTail := Run(ctx, Options{Path: path, Service: svc, Fix: true})
	if !fixedTail.Healthy || check(fixedTail, "sessions").Status != "fixed" {
		t.Fatalf("torn session tail not fixed: %+v", fixedTail.Checks)
	}
	after, _ := os.ReadFile(sessFullPath)
	if string(after) != string(goodBytes) {
		t.Fatalf("truncated session does not match valid prefix")
	}
	matches, _ := filepath.Glob(filepath.Join(path, "private", "locks", "sessions-sess-doc-01.jsonl.corrupt-*"))
	if len(matches) == 0 {
		t.Fatal("missing quarantine evidence in locks/")
	}
	qBytes, _ := os.ReadFile(matches[0])
	qStat, _ := os.Stat(matches[0])
	if string(qBytes) != string(torn) || (runtime.GOOS != "windows" && qStat.Mode().Perm() != 0o600) {
		t.Fatalf("quarantine file bytes or perm mismatch: perm=%o", qStat.Mode().Perm())
	}

	// 4. Tampered middle line -> doctor --fix refuses to truncate.
	tampered := strings.Replace(string(goodBytes), "session message 1", "TAMPERED", 1)
	if err := os.WriteFile(sessFullPath, []byte(tampered), 0o600); err != nil {
		t.Fatal(err)
	}
	badMid := Run(ctx, Options{Path: path, Service: svc, Fix: true})
	if badMid.Healthy || check(badMid, "sessions").Status != "error" {
		t.Fatalf("doctor --fix must refuse middle tamper: %+v", check(badMid, "sessions"))
	}
	if cur, _ := os.ReadFile(sessFullPath); string(cur) != tampered {
		t.Fatal("doctor --fix modified unrecoverable middle tamper")
	}

	// 5. Broken session: evidence ref in entries/ is detected by doctor.
	os.Remove(sessFullPath)
	brokenRef := Run(ctx, Options{Path: path, Service: svc})
	sc := check(brokenRef, "sessions")
	if brokenRef.Healthy || sc.Status != "error" || !strings.Contains(sc.Summary, "broken session ref") {
		t.Fatalf("broken session evidence ref not detected: %+v", sc)
	}
}
