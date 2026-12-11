package bio

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tynvik/sula-bio/internal/safeexec"
)

// TestRedTeamS12GoVsPythonSbverifyDivergence proves that Go and verifiers/python/sbverify.py
// must agree (BOTH reject) on malformed edge-case entities, entries, laws, and sessions.
func TestRedTeamS12GoVsPythonSbverifyDivergence(t *testing.T) {
	if _, err := safeexec.LookPath("python3"); err != nil {
		t.Skip("python3 not installed")
	}
	rootDir := repoRootDir(t)
	sbvPath := filepath.Join(rootDir, "verifiers", "python", "sbverify.py")

	makeEntity := func(gen map[string]any) []byte {
		eid, err := DeriveEID2(gen)
		if err != nil {
			t.Fatal(err)
		}
		obj := map[string]any{
			"crit":       []any{},
			"entity_id":  eid,
			"extensions": map[string]any{},
			"format":     EntityV1Format,
			"genesis":    gen,
		}
		raw, err := MarshalJCS(obj, true)
		if err != nil {
			t.Fatal(err)
		}
		return append(raw, '\n')
	}

	validNonce := strings.Repeat("a", 64)
	validDig := "sha256:" + strings.Repeat("b", 64)

	// 1. Entity with boolean threshold: true (Python isinstance(True, int) == True!).
	entBoolThr := makeEntity(map[string]any{
		"created_at":   "2026-12-10T00:00:00Z",
		"initial_name": "test",
		"kind":         "project",
		"nonce":        validNonce,
		"inception": map[string]any{
			"keys":        []any{"SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"},
			"next_digest": validDig,
			"threshold":   true,
		},
	})
	if _, goErr := ParseEntityV1(entBoolThr); goErr == nil {
		t.Fatal("Go unexpectedly accepted boolean threshold")
	}

	// 2. Entity with impossible calendar date "2026-02-31T99:99:99Z".
	entBadDate := makeEntity(map[string]any{
		"created_at":   "2026-02-31T99:99:99Z",
		"initial_name": "test",
		"kind":         "project",
		"nonce":        validNonce,
	})
	if _, goErr := ParseEntityV1(entBadDate); goErr == nil {
		t.Fatal("Go unexpectedly accepted impossible date")
	}

	// 3. Entity with non-string initial_name: 123.
	entIntName := makeEntity(map[string]any{
		"created_at":   "2026-12-10T00:00:00Z",
		"initial_name": int64(123),
		"kind":         "project",
		"nonce":        validNonce,
	})
	if _, goErr := ParseEntityV1(entIntName); goErr == nil {
		t.Fatal("Go unexpectedly accepted integer initial_name")
	}

	// 4. Entry with non-boolean erased: "yes".
	eid := "e2abcdefghijklmnopqrstuvwxyz234567"
	salt16, _ := hex.DecodeString(strings.Repeat("11", 16))
	_, validEntryRaw, err := BuildEntryV4(BuildEntryV4Input{
		EntityID: eid, Kind: "fact", TemporalLaw: "state",
		Title: "Valid title", Body: "Valid body",
		RecordedAt: "2026-12-10T00:00:00Z", SaltOverride: salt16,
	})
	if err != nil {
		t.Fatal(err)
	}
	badErasedEntry := strings.Replace(string(validEntryRaw), "\nformat: ", "\nerased: \"yes\"\nformat: ", 1)
	if _, goErr := ParseEntryV4([]byte(badErasedEntry), VerifyEntryV4Options{ExpectedEID: eid}); goErr == nil {
		t.Fatal("Go unexpectedly accepted non-boolean erased")
	}

	// 5. Session line with boolean turn_seq: true on turn 1 (Python True == 1!).
	sid := "sess-bool-div"
	h0 := SessionGenesisHashV2(eid, sid)
	co := map[string]any{"content_parts": []any{map[string]any{"type": "text", "text": "hi"}}, "attrib_evidence": map[string]any{}}
	cd, _ := TurnContentDigestV2(salt16, co)
	env := map[string]any{
		"client":          "test",
		"content":         cd,
		"conversation_id": "conv-1",
		"crit":            []any{},
		"entity_id":       eid,
		"format":          SessionTurnV2Format,
		"turn_id":         TurnIDV2(eid, "test", "conv-1", 1),
		"turn_index":      int64(1),
		"turn_seq":        true, // BOOLEAN!
	}
	chHex, _ := SessionTurnChainHashV2(h0, env)
	sessLine, _ := MarshalJCS(map[string]any{
		"chain_hash":  "sha256:" + chHex,
		"content_obj": co,
		"env":         env,
		"salt":        hex.EncodeToString(salt16),
	}, false)
	if _, goErr := VerifySessionLinesV2([][]byte{sessLine}, eid, sid, VerifySessionV2Options{}); goErr == nil {
		t.Fatal("Go unexpectedly accepted boolean turn_seq")
	}

	// Verify sbverify.py rejects ALL 5 edge-case inputs with the exact matching error codes via safeexec!
	vecDir := t.TempDir()
	catDir := filepath.Join(vecDir, "redteam")
	if err := os.MkdirAll(catDir, 0o700); err != nil {
		t.Fatal(err)
	}
	vecs := []map[string]any{
		{
			"id": "rt-ent-bool-threshold", "category": "entity",
			"input":  map[string]any{"raw": string(entBoolThr)},
			"expect": map[string]any{"error": ErrEntityIdentityInvalid},
		},
		{
			"id": "rt-ent-bad-date", "category": "entity",
			"input":  map[string]any{"raw": string(entBadDate)},
			"expect": map[string]any{"error": ErrInvalidTime},
		},
		{
			"id": "rt-ent-int-name", "category": "entity",
			"input":  map[string]any{"raw": string(entIntName)},
			"expect": map[string]any{"error": ErrEntityIdentityInvalid},
		},
		{
			"id": "rt-entry-nonbool-erased", "category": "entry",
			"input":  map[string]any{"raw": badErasedEntry, "eid": eid},
			"expect": map[string]any{"error": ErrCorruptEntry},
		},
		{
			"id": "rt-sess-bool-turn-seq", "category": "sessions",
			"input":  map[string]any{"lines": []string{string(sessLine)}, "eid": eid, "sid": sid},
			"expect": map[string]any{"error": ErrSessionCorrupt},
		},
	}
	rawVecs, err := json.Marshal(vecs)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(catDir, "vectors.json"), rawVecs, 0o600); err != nil {
		t.Fatal(err)
	}

	runner := safeexec.SystemRunner{}
	out, err := runner.Run(context.Background(), safeexec.Request{
		Op:      safeexec.OpPythonVerifier,
		Args:    []string{sbvPath, "--vectors", vecDir},
		Timeout: 15 * time.Second,
	})
	if err != nil || out.ExitCode != 0 {
		t.Fatalf("S1-2 DIVERGENCE: sbverify.py failed parity vectors: err=%v exit=%d stdout=%s stderr=%s", err, out.ExitCode, string(out.Stdout), out.Stderr)
	}
}
