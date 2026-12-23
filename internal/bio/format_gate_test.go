package bio

import (
	"os"
	"path/filepath"
	"testing"
)

func TestFormatGateParseAndMatrix(t *testing.T) {
	if len(FormatHeaderV1) != 31 {
		t.Fatalf("FormatHeaderV1 length = %d, want 31", len(FormatHeaderV1))
	}
	g, err := ParseFormatGate([]byte(FormatHeaderV1))
	if err != nil {
		t.Fatalf("ParseFormatGate valid: %v", err)
	}
	if g.Read != 1 || g.Write != 1 {
		t.Fatalf("got %+v, want {1 1}", g)
	}
	raw, err := MarshalFormatGate(g)
	if err != nil || string(raw) != FormatHeaderV1 {
		t.Fatalf("MarshalFormatGate = %q, %v", string(raw), err)
	}

	// 5-row gating matrix.
	access, err := EvaluateFormatGate(FormatGate{Read: 1, Write: 1}, 1, 1)
	if err != nil || access.ReadOnly {
		t.Fatalf("read=1 write=1 should allow rw: %+v %v", access, err)
	}
	if err := CheckFormatWrite(access); err != nil {
		t.Fatalf("rw write check failed: %v", err)
	}

	accessRO, err := EvaluateFormatGate(FormatGate{Read: 1, Write: 2}, 1, 1)
	if err != nil || !accessRO.ReadOnly {
		t.Fatalf("read=1 write=2 should downgrade to read-only: %+v %v", accessRO, err)
	}
	if err := CheckFormatWrite(accessRO); ErrorPayload(err).Code != ErrFormatReadOnly {
		t.Fatalf("expected %s, got %v", ErrFormatReadOnly, err)
	}

	if _, err := EvaluateFormatGate(FormatGate{Read: 2, Write: 2}, 1, 1); ErrorPayload(err).Code != ErrFormatTooNew {
		t.Fatalf("expected %s, got %v", ErrFormatTooNew, err)
	}
	if _, err := EvaluateFormatGate(FormatGate{Read: 0, Write: 1}, 1, 1); ErrorPayload(err).Code != ErrFormatTooOld {
		t.Fatalf("expected %s for read=0, got %v", ErrFormatTooOld, err)
	}

	malformed := []string{
		"",
		"sula-bio/format read=1 write=1",          // missing LF
		"sula-bio/format read=1 write=1\r\n",      // CRLF
		"sula-bio/format read=1 write=1 \n",       // trailing space
		" sula-bio/format read=1 write=1\n",       // leading space
		"sula-bio/format read=01 write=1\n",       // leading zero
		"sula-bio/format read=-1 write=1\n",       // negative
		"sula-bio/format read=1 write=1\nextra\n", // extra line
		"sula-bio/format write=1 read=1\n",        // swapped order
	}
	for _, tc := range malformed {
		if _, err := ParseFormatGate([]byte(tc)); ErrorPayload(err).Code != ErrFormatInvalid {
			t.Errorf("input %q: want %s, got %v", tc, ErrFormatInvalid, err)
		}
	}
}

func TestCheckFormatRoot(t *testing.T) {
	dir := t.TempDir()
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()

	// Missing FORMAT -> E_FORMAT_TOO_OLD.
	if _, err := CheckFormatRoot(root); ErrorPayload(err).Code != ErrFormatTooOld {
		t.Fatalf("missing FORMAT: want %s, got %v", ErrFormatTooOld, err)
	}

	// Valid FORMAT -> rw.
	if err := os.WriteFile(filepath.Join(dir, FormatFileName), []byte(FormatHeaderV1), 0o600); err != nil {
		t.Fatal(err)
	}
	acc, err := CheckFormatRoot(root)
	if err != nil || acc.ReadOnly {
		t.Fatalf("valid FORMAT: got %+v %v", acc, err)
	}

	// read=1 write=2 -> ro.
	if err := os.WriteFile(filepath.Join(dir, FormatFileName), []byte("sula-bio/format read=1 write=2\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	acc, err = CheckFormatRoot(root)
	if err != nil || !acc.ReadOnly {
		t.Fatalf("write=2 FORMAT: got %+v %v", acc, err)
	}
}
