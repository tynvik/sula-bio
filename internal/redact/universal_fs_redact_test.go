package redact

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// TestBlocklistRejectsCaseVariantInsideProtectedLedger verifies that a blocklist
// path pointing inside a protected ledger via different letter case cannot bypass
// containment checks on case-insensitive filesystems (macOS APFS / SMB / FAT32).
func TestBlocklistRejectsCaseVariantInsideProtectedLedger(t *testing.T) {
	base := t.TempDir()
	ledger := filepath.Join(base, "MyLedger")
	if err := os.MkdirAll(ledger, 0o700); err != nil {
		t.Fatal(err)
	}
	blInside := filepath.Join(ledger, "blocklist.txt")
	if err := os.WriteFile(blInside, []byte("secret-term\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// Exact path inside ledger must be rejected.
	if _, err := LoadPolicy(blInside, ledger); err == nil {
		t.Fatalf("expected LoadPolicy to reject blocklist inside protected ledger")
	}

	// Case-variant path on case-insensitive volume must ALSO be rejected!
	if runtime.GOOS == "darwin" {
		upperVariant := filepath.Join(base, strings.ToUpper("MyLedger"), "blocklist.txt")
		if st1, err1 := os.Stat(blInside); err1 == nil {
			if st2, err2 := os.Stat(upperVariant); err2 == nil && os.SameFile(st1, st2) {
				if _, err := LoadPolicy(upperVariant, ledger); err == nil {
					t.Fatalf("case-variant path %q bypassed protected ledger containment for %q", upperVariant, ledger)
				}
			}
		}
	}
}
