package upgrade

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

// TestRedTeamS22ManifestStrictJCSDuplicateKeys proves fetchManifestRaw rejects
// duplicate JSON keys (which standard json.Unmarshal silently accepts).
func TestRedTeamS22ManifestStrictJCSDuplicateKeys(t *testing.T) {
	dupJSON := `{"format":"sula-bio/release@1","release_seq":1,"release_seq":99,"version":"1.0.0","tag":"v1.0.0","channel":"stable","expires":"2030-01-01T00:00:00Z","next_digest":"sha256:0000000000000000000000000000000000000000000000000000000000000000","platforms":{}}`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(dupJSON))
	}))
	defer srv.Close()

	if _, err := fetchManifestRaw(context.Background(), srv.Client(), srv.URL); err == nil {
		t.Fatalf("S2-2 EXPLOITED: fetchManifestRaw accepted duplicate JSON keys in release manifest!")
	}
}
