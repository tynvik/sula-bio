//go:build faultinject

package store

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

func TestFaultBarrierChild(t *testing.T) {
	if len(os.Args) < 6 || os.Args[len(os.Args)-4] != "sula-fault-test" {
		return
	}
	args := os.Args[len(os.Args)-3:]
	h, err := OpenHome(args[0], true, "")
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	h.fault = func(step string) error {
		if step != args[1] {
			return nil
		}
		if err := os.WriteFile(filepath.Join(args[0], "barrier"), []byte(step), 0600); err != nil {
			return err
		}
		time.Sleep(time.Minute)
		return errors.New("barrier expired")
	}
	err = h.Update(context.Background(), func(tx *Tx) error {
		if args[2] == "replace" {
			return tx.Replace("target", []byte("new"), "key")
		}
		return tx.PublishNew("target", []byte("new"), "key")
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestFaultSIGKILL(t *testing.T) {
	for _, step := range []string{"create", "write", "chmod", "fileSync", "close", "link", "rename", "dirSync"} {
		t.Run(step, func(t *testing.T) {
			root := t.TempDir()
			h, err := OpenHome(root, true, "")
			if err != nil {
				t.Fatal(err)
			}
			defer h.Close()
			action := "publish"
			if step == "rename" {
				action = "replace"
				if err := os.WriteFile(filepath.Join(root, "target"), []byte("old"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			exe, err := os.Executable()
			if err != nil {
				t.Fatal(err)
			}
			proc, err := os.StartProcess(exe, []string{exe, "-test.run=^TestFaultBarrierChild$", "--", "sula-fault-test", root, step, action},
				&os.ProcAttr{Files: []*os.File{os.Stdin, os.Stdout, os.Stderr}})
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = proc.Kill(); _, _ = proc.Wait() }()
			deadline := time.Now().Add(5 * time.Second)
			for {
				if raw, err := os.ReadFile(filepath.Join(root, "barrier")); err == nil && string(raw) == step {
					break
				}
				if time.Now().After(deadline) {
					t.Fatal("child never reached barrier")
				}
				time.Sleep(5 * time.Millisecond)
			}
			if err := proc.Kill(); err != nil {
				t.Fatal(err)
			}
			status, err := proc.Wait()
			if err != nil || status.Sys().(syscall.WaitStatus).Signal() != syscall.SIGKILL {
				t.Fatalf("wait: %v %v", status, err)
			}
			raw, readErr := ReadRegularBounded(h.Root(), "target", 10)
			switch step {
			case "rename":
				if readErr != nil || string(raw) != "old" {
					t.Fatalf("lost old target %q %v", raw, readErr)
				}
			case "dirSync":
				if readErr != nil || string(raw) != "new" {
					t.Fatalf("lost visible target %q %v", raw, readErr)
				}
			default:
				if !errors.Is(readErr, os.ErrNotExist) {
					t.Fatalf("partial record visible %q %v", raw, readErr)
				}
			}
			err = h.Update(context.Background(), func(tx *Tx) error {
				if step == "rename" {
					return tx.Replace("target", []byte("new"), "key")
				}
				if step == "dirSync" {
					return tx.SyncExisting("target")
				}
				return tx.PublishNew("target", []byte("new"), "key")
			})
			if err != nil {
				t.Fatal(err)
			}
			raw, err = ReadRegularBounded(h.Root(), "target", 32)
			if err != nil || string(raw) != "new" {
				t.Fatalf("retry: %q %v", raw, err)
			}
		})
	}
}
