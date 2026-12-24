package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRecoverCopiesOnlyChangesNoRecords(t *testing.T) {
	base := t.TempDir()
	t.Setenv("HOME", base)
	t.Setenv("USERPROFILE", base)
	t.Setenv("SULA_BIO_CONFIG", filepath.Join(base, "cfg"))
	t.Setenv("SULA_BIO_DATA", filepath.Join(base, "data"))
	ledger := filepath.Join(base, "p", ".sula-bio")
	if err := os.MkdirAll(filepath.Dir(ledger), 0o700); err != nil {
		t.Fatal(err)
	}
	cli := func(args ...string) string {
		t.Helper()
		var out, errOut bytes.Buffer
		if code := run(append([]string{"--home", ledger}, args...), strings.NewReader(""), &out, &errOut); code != 0 {
			t.Fatalf("%v: exit %d: %s", args, code, errOut.String())
		}
		return out.String()
	}
	cli("init", "--kind", "project", "--name", "copies", "--no-git")
	for _, k := range []string{"copy-1", "copy-2"} {
		cli("tell", "--kind", "fact", "--topic", "architecture", "--source", "agent", "--title", k, "--text", k, "--idempotency-key", k)
	}
	files, _ := filepath.Glob(filepath.Join(ledger, "entries", "*", "*.md"))
	if len(files) < 2 {
		t.Fatalf("expected at least 2 records, got %v", files)
	}
	broken, gone := files[0], files[1]
	if err := os.WriteFile(broken, []byte("broken"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(gone); err != nil {
		t.Fatal(err)
	}
	cli("recover", "--copies-only")
	if raw, _ := os.ReadFile(broken); string(raw) != "broken" {
		t.Fatal("--copies-only rewrote a damaged file")
	}
	if _, err := os.Stat(gone); !os.IsNotExist(err) {
		t.Fatal("--copies-only brought back a deleted file")
	}
	cli("recover")
	if raw, _ := os.ReadFile(broken); string(raw) == "broken" {
		t.Fatal("plain recover should repair the damaged file")
	}
}
