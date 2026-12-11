//go:build faultinject

package doctor

import (
	"context"
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/tynvik/sula-bio/internal/store"
)

func TestRepairInterruptedKeepsPreimage(t *testing.T) {
	path, cfg, svc := ledger(t)
	addLaws(t, path, cfg, svc, 2)
	history := filepath.Join(path, "laws.history.jsonl")
	good, _ := os.ReadFile(history)
	torn := append(append([]byte{}, good...), []byte(`{"v":3,"seq":3`)...)
	os.WriteFile(history, torn, 0o600)
	h, err := store.OpenHome(path, true, "")
	if err != nil {
		t.Fatal(err)
	}
	h.SetFaultHook(func(step string) error {
		if step == "rename" {
			return syscall.EIO
		}
		return nil
	})
	// Drive the repair through the same code path with an injected rename failure.
	err = h.Update(context.Background(), func(tx *store.Tx) error {
		if err := tx.PublishPrivate("locks/laws.history.jsonl.corrupt-1", torn, "q"); err != nil {
			return err
		}
		return tx.Replace("laws.history.jsonl", good, "t")
	})
	h.Close()
	if err == nil {
		t.Fatal("injected rename failure ignored")
	}
	if now, _ := os.ReadFile(history); string(now) != string(torn) {
		t.Fatal("failed repair changed the original")
	}
	rep := Run(context.Background(), Options{Path: path, Fix: true})
	if c := check(rep, "laws"); c.Status != "fixed" {
		t.Fatalf("repair after interruption: %+v", c)
	}
	if now, _ := os.ReadFile(history); string(now) != string(good) {
		t.Fatal("repaired bytes differ from the valid prefix")
	}
}
