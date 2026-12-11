package bio

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"io"
	"regexp"
	"strings"

	"github.com/tynvik/sula-bio/internal/redact"
)

// randReader is injectable for testing fail-closed CSPRNG behavior.
var randReader io.Reader = rand.Reader

// cryptoRandBytes reads n cryptographically secure random bytes from the OS
// CSPRNG. It fails closed with E_CRYPTO_RNG and never falls back to system time.
func cryptoRandBytes(n int) ([]byte, error) {
	if n <= 0 {
		return nil, fail(ErrInvalidRequest, "random byte length must be positive")
	}
	buf := make([]byte, n)
	if _, err := io.ReadFull(randReader, buf); err != nil {
		return nil, fail(ErrCryptoRNG, "OS CSPRNG read failed: "+err.Error())
	}
	return buf, nil
}

// cryptoRandHex returns nBytes of OS CSPRNG randomness encoded as lowercase hex.
func cryptoRandHex(nBytes int) (string, error) {
	buf, err := cryptoRandBytes(nBytes)
	if err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}

// defaultActor returns a portable, non-PII default actor identifier so OS
// usernames never leak into shared-plane tracked files.
func defaultActor() string {
	return "agent"
}

func marshalJSONPretty(v any) ([]byte, error) {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(b, '\n'), nil
}

func collapseHits(hits []redact.Hit) []redact.Hit {
	if len(hits) == 0 {
		return nil
	}
	counts := make(map[string]int)
	var order []string
	for _, h := range hits {
		if _, ok := counts[h.Type]; !ok {
			order = append(order, h.Type)
		}
		counts[h.Type] += h.Count
	}
	out := make([]redact.Hit, 0, len(order))
	for _, k := range order {
		out = append(out, redact.Hit{Type: k, Count: counts[k]})
	}
	return out
}

// reverseDNSPattern matches a reverse-DNS namespace with at least two dot-separated
// lowercase ASCII labels (e.g., "org.example", "com.acme.importer").
var reverseDNSPattern = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)+$`)

// IsReverseDNS reports whether s is a valid reverse-DNS namespace identifier.
func IsReverseDNS(s string) bool {
	return len(s) >= 3 && len(s) <= 128 && reverseDNSPattern.MatchString(s)
}

// IsReverseDNSKey reports whether s has the open "<reverse-dns>:<key>" form
// required by Standard 1.0 for extensible imported_from and event_time.basis values.
func IsReverseDNSKey(s string) bool {
	ns, key, ok := strings.Cut(s, ":")
	if !ok || !IsReverseDNS(ns) {
		return false
	}
	return len(key) > 0 && len(key) <= 256 && singleLine(key, 256)
}
