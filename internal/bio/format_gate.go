package bio

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"strconv"

	"github.com/tynvik/sula-bio/internal/store"
)

const (
	// FormatFileName is the standalone format gatekeeper filename inside .sula-bio/.
	FormatFileName = "FORMAT"

	// FormatHeaderV1 is the exact 31-byte Standard 1.0 FORMAT content.
	FormatHeaderV1 = "sula-bio/format read=1 write=1\n"

	// SupportedReadVersion is the highest FORMAT read version supported by this implementation.
	SupportedReadVersion = 1

	// SupportedWriteVersion is the highest FORMAT write version supported by this implementation.
	SupportedWriteVersion = 1

	maxFormatBytes = 128
)

// FormatGate represents the parsed version pair from .sula-bio/FORMAT.
type FormatGate struct {
	Read  int `json:"read"`
	Write int `json:"write"`
}

// FormatAccess summarizes the permitted access level for a ledger after
// evaluating its FormatGate against implementation capabilities.
type FormatAccess struct {
	Gate     FormatGate `json:"gate"`
	ReadOnly bool       `json:"read_only"`
}

// CanWrite reports whether writes are permitted under this FORMAT access level.
func (a FormatAccess) CanWrite() bool {
	return !a.ReadOnly
}

// ParseFormatGate strictly parses the single-line ASCII grammar:
//
//	format-file = "sula-bio/format read=" 1*DIGIT " write=" 1*DIGIT LF
//
// Any CRLF, missing LF, extra lines, whitespace drift, leading zero on a
// multi-digit integer, or non-ASCII byte returns E_FORMAT_INVALID.
func ParseFormatGate(raw []byte) (FormatGate, error) {
	if len(raw) == 0 || len(raw) > maxFormatBytes {
		return FormatGate{}, fail(ErrFormatInvalid, "FORMAT file length out of bounds")
	}
	if raw[len(raw)-1] != '\n' {
		return FormatGate{}, fail(ErrFormatInvalid, "FORMAT must terminate with a single LF byte")
	}
	line := raw[:len(raw)-1]
	if bytes.ContainsAny(line, "\r\n") {
		return FormatGate{}, fail(ErrFormatInvalid, "FORMAT must be a single LF-terminated ASCII line")
	}
	const prefix = "sula-bio/format read="
	if !bytes.HasPrefix(line, []byte(prefix)) {
		return FormatGate{}, fail(ErrFormatInvalid, "FORMAT missing required prefix")
	}
	rest := line[len(prefix):]
	const mid = " write="
	idx := bytes.Index(rest, []byte(mid))
	if idx <= 0 {
		return FormatGate{}, fail(ErrFormatInvalid, "FORMAT missing read/write separator")
	}
	readStr := string(rest[:idx])
	writeStr := string(rest[idx+len(mid):])
	if writeStr == "" {
		return FormatGate{}, fail(ErrFormatInvalid, "FORMAT missing write version")
	}
	readVer, ok := parseStrictASCIIUint(readStr)
	if !ok {
		return FormatGate{}, fail(ErrFormatInvalid, fmt.Sprintf("invalid FORMAT read version %q", readStr))
	}
	writeVer, ok := parseStrictASCIIUint(writeStr)
	if !ok {
		return FormatGate{}, fail(ErrFormatInvalid, fmt.Sprintf("invalid FORMAT write version %q", writeStr))
	}
	return FormatGate{Read: readVer, Write: writeVer}, nil
}

func parseStrictASCIIUint(s string) (int, bool) {
	if len(s) == 0 || len(s) > 9 {
		return 0, false
	}
	if len(s) > 1 && s[0] == '0' {
		return 0, false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return 0, false
		}
	}
	n, err := strconv.Atoi(s)
	if err != nil || n < 0 {
		return 0, false
	}
	return n, true
}

// MarshalFormatGate encodes g into the canonical single-line FORMAT representation.
func MarshalFormatGate(g FormatGate) ([]byte, error) {
	if g.Read < 1 || g.Write < 1 {
		return nil, fail(ErrFormatInvalid, "FORMAT read and write versions must be >= 1")
	}
	return []byte(fmt.Sprintf("sula-bio/format read=%d write=%d\n", g.Read, g.Write)), nil
}

// EvaluateFormatGate applies the 5-row Standard 1.0 gating matrix (SPEC-1.0 §4.1).
func EvaluateFormatGate(g FormatGate, supportedRead, supportedWrite int) (FormatAccess, error) {
	if g.Read < 1 || g.Write < 1 {
		return FormatAccess{}, fail(ErrFormatTooOld, fmt.Sprintf("FORMAT read=%d write=%d is below minimum supported version 1", g.Read, g.Write))
	}
	if g.Read > supportedRead {
		return FormatAccess{}, fail(ErrFormatTooNew, fmt.Sprintf("FORMAT read=%d exceeds supported read version %d", g.Read, supportedRead))
	}
	if g.Write > supportedWrite {
		return FormatAccess{Gate: g, ReadOnly: true}, nil
	}
	return FormatAccess{Gate: g, ReadOnly: false}, nil
}

// CheckFormatWrite enforces read-only downgrade when write > SupportedWriteVersion.
func CheckFormatWrite(access FormatAccess) error {
	if access.ReadOnly {
		return fail(ErrFormatReadOnly, fmt.Sprintf("ledger FORMAT write=%d exceeds supported write version %d; session is read-only", access.Gate.Write, SupportedWriteVersion))
	}
	return nil
}

// CheckFormatRoot reads and validates .sula-bio/FORMAT from a pinned root directory
// before opening bio.json or any other ledger artifact.
func CheckFormatRoot(root *os.Root) (FormatAccess, error) {
	raw, err := store.ReadRegularBounded(root, FormatFileName, maxFormatBytes)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			if raw, bErr := store.ReadRegularBounded(root, "bio.json", 1<<20); bErr == nil {
				if _, pErr := ParseEntityV1(raw); pErr == nil {
					return FormatAccess{}, fail(ErrFormatTooOld, ".sula-bio/FORMAT is missing, but bio.json is a valid Standard 1.0 identity; run `sula-bio --home <ledger> recover` to restore FORMAT")
				}
			}
			return FormatAccess{}, fail(ErrFormatTooOld, ".sula-bio/FORMAT is missing (pre-1.0 legacy ledger); fail closed")
		}
		return FormatAccess{}, err
	}
	g, err := ParseFormatGate(raw)
	if err != nil {
		return FormatAccess{}, err
	}
	return EvaluateFormatGate(g, SupportedReadVersion, SupportedWriteVersion)
}
