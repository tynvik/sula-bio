//go:build faultinject

package bio

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/tynvik/sula-bio/internal/store"
)

func TestCommitUnknownConverges(t *testing.T) {
	for _, tc := range []struct {
		step string
		err  error
	}{{"dirSync", syscall.EIO}, {"dirSync", syscall.ENOSPC}, {"link", syscall.EXDEV}, {"fileSync", syscall.EIO}, {"create", syscall.EROFS}} {
		t.Run(tc.step+"-"+tc.err.Error(), func(t *testing.T) {
			h, cfg, svc := freshLedger(t, "fault")
			h.SetFaultHook(func(step string) error {
				if step == tc.step {
					return tc.err
				}
				return nil
			})
			req := RecordInput{Title: "fault", Body: "b", SourceType: "told:agent", IdempotencyKey: "fault-key-01", Channel: "mcp"}
			_, err := svc.Record(context.Background(), h, cfg.EntityID, req)
			code := ErrorPayload(err).Code
			if tc.step == "dirSync" && code != "E_COMMIT_UNKNOWN" || tc.step != "dirSync" && (err == nil || code == "E_COMMIT_UNKNOWN") {
				t.Fatalf("step %s: %v", tc.step, err)
			}
			h.SetFaultHook(nil)
			r, err := svc.Record(context.Background(), h, cfg.EntityID, req)
			if err != nil || r.Replayed != (tc.step == "dirSync") {
				t.Fatalf("retry: %+v %v", r, err)
			}
			entries, _ := EnumerateEntries(h.Root(), cfg)
			if len(entries) != 1 || entries[0].ID != r.ID {
				t.Fatalf("converged to %d entries", len(entries))
			}
		})
	}
}

// TestRecordKillChild is the child half of TestSIGKILLDuringRecord.
func TestRecordKillChild(t *testing.T) {
	if len(os.Args) < 4 || os.Args[len(os.Args)-3] != "sula-kill-record" {
		return
	}
	root, step := os.Args[len(os.Args)-2], os.Args[len(os.Args)-1]
	h, err := store.OpenHome(root, true, "")
	if err != nil {
		t.Fatal(err)
	}
	cfg, _ := LoadConfigV3(h.Root())
	h.SetFaultHook(func(s string) error {
		if s == step {
			os.WriteFile(filepath.Join(filepath.Dir(root), "barrier"), []byte(s), 0o600)
			time.Sleep(time.Minute)
		}
		return nil
	})
	svc := Service{BlocklistPath: filepath.Join(filepath.Dir(root), "absent-blocklist")}
	svc.Record(context.Background(), h, cfg.EntityID, RecordInput{Title: "kill", Body: "b", SourceType: "told:agent", IdempotencyKey: "kill-key-001", Channel: "mcp"})
}

func TestSIGKILLDuringRecord(t *testing.T) {
	for _, step := range []string{"create", "write", "chmod", "fileSync", "close", "link", "dirSync"} {
		t.Run(step, func(t *testing.T) {
			h, cfg, svc := freshLedger(t, "kill")
			exe, _ := os.Executable()
			p, err := os.StartProcess(exe, []string{exe, "-test.run=^TestRecordKillChild$", "--", "sula-kill-record", h.Path(), step}, &os.ProcAttr{Files: []*os.File{os.Stdin, os.Stdout, os.Stderr}})
			if err != nil {
				t.Fatal(err)
			}
			deadline := time.Now().Add(10 * time.Second)
			for {
				if raw, err := os.ReadFile(filepath.Join(filepath.Dir(h.Path()), "barrier")); err == nil && string(raw) == step {
					break
				}
				if time.Now().After(deadline) {
					p.Kill()
					t.Fatal("barrier not reached")
				}
				time.Sleep(5 * time.Millisecond)
			}
			p.Kill()
			p.Wait()
			entries, err := EnumerateEntries(h.Root(), cfg)
			if err != nil {
				t.Fatalf("ledger unreadable after SIGKILL: %v", err)
			}
			visible := len(entries)
			r, err := svc.Record(context.Background(), h, cfg.EntityID, RecordInput{Title: "kill", Body: "b", SourceType: "told:agent", IdempotencyKey: "kill-key-001", Channel: "mcp"})
			if err != nil {
				t.Fatalf("retry: %v", err)
			}
			if r.Replayed != (visible == 1) {
				t.Fatalf("visible %d replayed %t", visible, r.Replayed)
			}
			entries, _ = EnumerateEntries(h.Root(), cfg)
			if len(entries) != 1 {
				t.Fatalf("%d entries after retry", len(entries))
			}
			if !errors.Is(nil, nil) {
				t.Fatal()
			}
		})
	}
}

func TestSessionAppendFaultInjectionConverges(t *testing.T) {
	for _, tc := range []struct {
		step string
		err  error
	}{{"dirSync", syscall.EIO}, {"fileSync", syscall.EIO}, {"rename", syscall.ENOSPC}, {"create", syscall.EROFS}} {
		t.Run(tc.step+"-"+tc.err.Error(), func(t *testing.T) {
			h, cfg, svc := freshLedger(t, "sess-fault")
			ctx := context.Background()
			// First turn succeeds cleanly so second turn exercises atomic Replace.
			if _, err := svc.SessionAppend(ctx, h, cfg.EntityID, SessionAppendInput{
				SessionID: "sess-fault-01", Role: "user", Content: "first turn",
				IdempotencyKey: "sf-turn-0001", Channel: "mcp",
			}); err != nil {
				t.Fatal(err)
			}
			h.SetFaultHook(func(step string) error {
				if step == tc.step {
					return tc.err
				}
				return nil
			})
			req := SessionAppendInput{
				SessionID: "sess-fault-01", Role: "assistant", Content: "second turn",
				IdempotencyKey: "sf-turn-0002", Channel: "mcp",
			}
			_, err := svc.SessionAppend(ctx, h, cfg.EntityID, req)
			code := ErrorPayload(err).Code
			if tc.step == "dirSync" && code != "E_COMMIT_UNKNOWN" || tc.step != "dirSync" && (err == nil || code == "E_COMMIT_UNKNOWN") {
				t.Fatalf("step %s: %v", tc.step, err)
			}
			h.SetFaultHook(nil)
			rec, err := svc.SessionAppend(ctx, h, cfg.EntityID, req)
			if err != nil || rec.Replayed != (tc.step == "dirSync") {
				t.Fatalf("retry: %+v %v", rec, err)
			}
			ps, err := ReadSession(h.SessionsRoot(), cfg, "sess-fault-01")
			if err != nil || len(ps.Turns) != 2 {
				t.Fatalf("converged to %d turns err=%v", len(ps.Turns), err)
			}
		})
	}
}
