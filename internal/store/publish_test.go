package store

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

func TestTransactionWorker(t *testing.T) {
	if len(os.Args) < 6 || os.Args[len(os.Args)-4] != "sula-test-worker" {
		return
	}
	args := os.Args[len(os.Args)-3:]
	home, err := OpenHome(args[0], true, "")
	if err != nil {
		t.Fatal(err)
	}
	defer home.Close()
	if args[2] == "hold" {
		err = home.Update(context.Background(), func(*Tx) error {
			if err := os.WriteFile(filepath.Join(args[0], "held"), nil, 0600); err != nil {
				return err
			}
			time.Sleep(30 * time.Second)
			return nil
		})
	} else {
		ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
		defer cancel()
		for i := 0; i < 20; i++ {
			name := fmt.Sprintf("entry-%s-%02d", args[1], i)
			err = home.Update(ctx, func(tx *Tx) error {
				return tx.PublishNew(name, []byte(name+"\n"), name)
			})
			if err != nil {
				break
			}
		}
	}
	if err != nil {
		t.Fatal(err)
	}
}

func testWorker(t *testing.T, root, id, action string) *os.Process {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	worker, err := os.StartProcess(exe, []string{exe, "-test.run=^TestTransactionWorker$", "--", "sula-test-worker", root, id, action},
		&os.ProcAttr{Files: []*os.File{os.Stdin, os.Stdout, os.Stderr}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = worker.Kill(); _, _ = worker.Wait() })
	return worker
}

func TestFirstWriterAcross50Processes(t *testing.T) {
	root := t.TempDir()
	home, err := OpenHome(root, true, "")
	if err != nil {
		t.Fatal(err)
	}
	defer home.Close()
	if _, err := os.Lstat(filepath.Join(home.PrivatePath(), "locks")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("lock exists before writes")
	}
	workers := make([]*os.Process, 50)
	for i := range workers {
		workers[i] = testWorker(t, root, strconv.Itoa(i), "write")
	}
	var wg sync.WaitGroup
	for _, worker := range workers {
		wg.Go(func() {
			status, err := worker.Wait()
			if err != nil || !status.Success() {
				t.Errorf("child %v: %v", status, err)
			}
		})
	}
	wg.Wait()
	for i := range workers {
		for n := range 20 {
			name := fmt.Sprintf("entry-%d-%02d", i, n)
			raw, err := ReadRegularBounded(home.Root(), name, 256)
			if err != nil || string(raw) != name+"\n" {
				t.Fatalf("entry %s: %q %v", name, raw, err)
			}
		}
	}
	items, err := os.ReadDir(filepath.Join(home.PrivatePath(), "locks"))
	if err != nil || len(items) != 1 || items[0].Name() != "write.lock" {
		t.Fatalf("lock directory: %v %v", items, err)
	}
	first, err := os.Stat(filepath.Join(home.PrivatePath(), "locks", "write.lock"))
	if err != nil {
		t.Fatal(err)
	}
	child := testWorker(t, root, "0", "hold")
	deadline := time.Now().Add(5 * time.Second)
	for {
		if _, err := os.Stat(filepath.Join(root, "held")); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("child failed to acquire lock")
		}
		time.Sleep(5 * time.Millisecond)
	}
	start := time.Now()
	if obtained, err := home.TryUpdate(context.Background(), func(*Tx) error { return errors.New("acquired busy lock") }); obtained || err != nil || time.Since(start) > 100*time.Millisecond {
		t.Fatalf("TryUpdate got %t %v after %v", obtained, err, time.Since(start))
	}
	if err := child.Kill(); err != nil {
		t.Fatal(err)
	}
	if _, err := child.Wait(); err != nil {
		t.Fatal(err)
	}
	if err := home.Update(context.Background(), func(*Tx) error { return nil }); err != nil {
		t.Fatal(err)
	}
	last, err := os.Stat(filepath.Join(home.PrivatePath(), "locks", "write.lock"))
	if err != nil || !os.SameFile(first, last) {
		t.Fatal("write lock inode replaced")
	}
	t.Log("50 distinct child writers, 1000 verified records, one permanent lock, nonblocking busy detection and recovery after SIGKILL")
}

func TestPublicationBoundaries(t *testing.T) {
	home, err := OpenHome(t.TempDir(), true, "")
	if err != nil {
		t.Fatal(err)
	}
	defer home.Close()
	for _, step := range []string{"create", "write", "chmod", "fileSync", "close", "link", "dirSync"} {
		t.Run(step, func(t *testing.T) {
			home.fault = func(current string) error {
				if current == step {
					return syscall.ENOSPC
				}
				return nil
			}
			path := "record-" + step
			err := home.Update(context.Background(), func(tx *Tx) error { return tx.PublishNew(path, []byte("original"), "original-key") })
			var unknown *CommitUnknownError
			raw, readErr := ReadRegularBounded(home.Root(), path, 32)
			if step == "dirSync" {
				if !errors.As(err, &unknown) || unknown.OpKey != "original-key" || readErr != nil || string(raw) != "original" {
					t.Fatalf("unknown: %v %q %v", err, raw, readErr)
				}
			} else if !errors.Is(err, syscall.ENOSPC) || !errors.Is(readErr, os.ErrNotExist) {
				t.Fatalf("pre-publish: %v %v", err, readErr)
			}
			home.fault = nil
			err = home.Update(context.Background(), func(tx *Tx) error {
				if step == "dirSync" {
					if err := tx.PublishNew(path, []byte("replacement"), "original-key"); !errors.Is(err, ErrAlreadyExists) {
						return fmt.Errorf("existing record: %v", err)
					}
					return tx.SyncExisting(path)
				}
				return tx.PublishNew(path, []byte("original"), "original-key")
			})
			if err != nil {
				t.Fatal(err)
			}
			raw, err = ReadRegularBounded(home.Root(), path, 32)
			if err != nil || string(raw) != "original" {
				t.Fatalf("retry: %q %v", raw, err)
			}
		})
	}
}

func TestBoundedRegularFiles(t *testing.T) {
	dir := t.TempDir()
	root, err := OpenDirPinned(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	names := []string{"manifest", "linked"}
	if err := makeTestFIFO(filepath.Join(dir, "pipe"), 0600); err == nil {
		names = append([]string{"pipe"}, names...)
	}
	if err := os.WriteFile(filepath.Join(dir, "manifest"), []byte(strings.Repeat("x", 1024)), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("manifest", filepath.Join(dir, "linked")); err != nil {
		t.Fatal(err)
	}
	for _, name := range names {
		if _, err := ReadRegularBounded(root, name, 64); err == nil {
			t.Fatalf("read %s beyond policy", name)
		}
	}
}

// T02: a ledger root that is moved or replaced while waiting for the lock is
// detected; the writer never follows the path to a different directory.
func TestRootSwapAndTierBErrors(t *testing.T) {
	parent := t.TempDir()
	root := filepath.Join(parent, "ledger")
	if err := os.Mkdir(root, 0o700); err != nil {
		t.Fatal(err)
	}
	home, err := OpenHome(root, true, "")
	if err != nil {
		t.Fatal(err)
	}
	defer home.Close()
	if err := os.Rename(root, root+"-moved"); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(root, 0o700); err != nil {
		t.Fatal(err)
	}
	err = home.Update(context.Background(), func(tx *Tx) error { return tx.PublishNew("x", []byte("x"), "k") })
	var e *Error
	if !errors.As(err, &e) || e.Code != "E_ENTITY_CHANGED" {
		t.Fatalf("swap: %v", err)
	}
	if items, _ := os.ReadDir(root); len(items) != 0 {
		t.Fatal("wrote into the replacement directory")
	}
	os.RemoveAll(root)
	err = home.Update(context.Background(), func(tx *Tx) error { return nil })
	if !errors.As(err, &e) || e.Code != "E_ENTITY_OFFLINE" {
		t.Fatalf("offline: %v", err)
	}
	ro, err := OpenHome(root+"-moved", false, "")
	if err != nil {
		t.Fatal(err)
	}
	defer ro.Close()
	if err := ro.Update(context.Background(), func(*Tx) error { return nil }); !errors.As(err, &e) || e.Code != "E_FS_READONLY" {
		t.Fatalf("read-only handle must refuse writes: %v", err)
	}
}
