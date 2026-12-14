package bio

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/tynvik/sula-bio/internal/safeexec"
	"github.com/tynvik/sula-bio/internal/store"
)

type specVector struct {
	ID          string         `json:"id"`
	Category    string         `json:"category"`
	Description string         `json:"description"`
	Input       map[string]any `json:"input"`
	Expect      map[string]any `json:"expect"`
}

func repoRootDir(t *testing.T) string {
	t.Helper()
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("runtime.Caller failed")
	}
	return filepath.Clean(filepath.Join(filepath.Dir(file), "..", ".."))
}

func loadVectors(t *testing.T, cat string) []specVector {
	t.Helper()
	p := filepath.Join(repoRootDir(t), "spec", "vectors", cat, "vectors.json")
	raw, err := os.ReadFile(p)
	if err != nil {
		t.Fatalf("read vectors %s: %v", cat, err)
	}
	var out []specVector
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatalf("parse vectors %s: %v", cat, err)
	}
	if len(out) == 0 {
		t.Fatalf("vectors %s is empty", cat)
	}
	return out
}

func assertVectorError(t *testing.T, v specVector, err error) bool {
	t.Helper()
	wantErr, wantHasErr := v.Expect["error"].(string)
	if wantHasErr {
		if err == nil {
			t.Fatalf("%s (%s): expected error %s, got nil", v.ID, v.Description, wantErr)
		}
		got := ErrorPayload(err).Code
		if got != wantErr {
			t.Fatalf("%s (%s): expected error %s, got %s (%v)", v.ID, v.Description, wantErr, got, err)
		}
		return true
	}
	if err != nil {
		t.Fatalf("%s (%s): unexpected error %s (%v)", v.ID, v.Description, ErrorPayload(err).Code, err)
	}
	return false
}

func TestSpecVectorsGoWP1(t *testing.T) {
	t.Run("format", func(t *testing.T) {
		vecs := loadVectors(t, "format")
		for _, v := range vecs {
			sr := 1
			if n, ok := v.Input["supported_read"].(float64); ok {
				sr = int(n)
			}
			sw := 1
			if n, ok := v.Input["supported_write"].(float64); ok {
				sw = int(n)
			}
			wantWrite, _ := v.Input["write"].(bool)

			rawVal, exists := v.Input["raw"]
			if !exists || rawVal == nil {
				err := fail(ErrFormatTooOld, ".sula-bio/FORMAT missing")
				assertVectorError(t, v, err)
				continue
			}
			rawStr, _ := rawVal.(string)
			g, err := ParseFormatGate([]byte(rawStr))
			if err != nil {
				assertVectorError(t, v, err)
				continue
			}
			acc, err := EvaluateFormatGate(g, sr, sw)
			if err != nil {
				assertVectorError(t, v, err)
				continue
			}
			if wantWrite && acc.ReadOnly {
				err = CheckFormatWrite(acc)
				assertVectorError(t, v, err)
				continue
			}
			if assertVectorError(t, v, nil) {
				continue
			}
			if wantRead, ok := v.Expect["read"].(float64); ok && acc.Gate.Read != int(wantRead) {
				t.Fatalf("%s: read=%d want %d", v.ID, acc.Gate.Read, int(wantRead))
			}
			if wantWr, ok := v.Expect["write"].(float64); ok && acc.Gate.Write != int(wantWr) {
				t.Fatalf("%s: write=%d want %d", v.ID, acc.Gate.Write, int(wantWr))
			}
			if wantRO, ok := v.Expect["read_only"].(bool); ok && acc.ReadOnly != wantRO {
				t.Fatalf("%s: read_only=%v want %v", v.ID, acc.ReadOnly, wantRO)
			}
		}
	})

	t.Run("jcs", func(t *testing.T) {
		vecs := loadVectors(t, "jcs")
		for _, v := range vecs {
			if op, _ := v.Input["op"].(string); op == "frame_tuple" {
				rawParts, _ := v.Input["parts_hex"].([]any)
				parts := make([][]byte, 0, len(rawParts))
				for _, rp := range rawParts {
					b, err := hex.DecodeString(rp.(string))
					if err != nil {
						t.Fatalf("%s: decode part hex: %v", v.ID, err)
					}
					parts = append(parts, b)
				}
				got := hex.EncodeToString(FrameTuple(parts...))
				if want := v.Expect["hex"].(string); got != want {
					t.Fatalf("%s: FrameTuple=%s want %s", v.ID, got, want)
				}
				continue
			}

			var raw []byte
			if rh, ok := v.Input["raw_hex"].(string); ok {
				b, err := hex.DecodeString(rh)
				if err != nil {
					t.Fatalf("%s: decode raw_hex: %v", v.ID, err)
				}
				raw = b
			} else {
				raw = []byte(v.Input["raw"].(string))
			}
			env := true
			if e, ok := v.Input["envelope"].(bool); ok {
				env = e
			}
			verifyCanon, _ := v.Input["verify_canonical"].(bool)

			var val any
			var err error
			if verifyCanon {
				val, err = VerifyCanonicalJCS(raw, env)
			} else {
				val, err = ParseStrictJCS(raw, env)
			}
			if err != nil {
				assertVectorError(t, v, err)
				continue
			}
			canon, err := MarshalJCS(val, env)
			if assertVectorError(t, v, err) {
				continue
			}
			if want := v.Expect["canonical"].(string); string(canon) != want {
				t.Fatalf("%s (%s): canonical=%q want %q", v.ID, v.Description, string(canon), want)
			}
		}
	})

	t.Run("entity", func(t *testing.T) {
		vecs := loadVectors(t, "entity")
		for _, v := range vecs {
			var raw []byte
			if rh, ok := v.Input["raw_hex"].(string); ok {
				b, err := hex.DecodeString(rh)
				if err != nil {
					t.Fatalf("%s: decode raw_hex: %v", v.ID, err)
				}
				raw = b
			} else {
				raw = []byte(v.Input["raw"].(string))
			}
			ent, err := ParseEntityV1(raw)
			if err != nil {
				assertVectorError(t, v, err)
				continue
			}
			if laMap, ok := v.Input["live_anchors"].(map[string]any); ok && ent.Genesis.Anchors != nil {
				var live AnchorsV1
				if commits, ok := laMap["git_root_commits"].([]any); ok {
					for _, c := range commits {
						live.GitRootCommits = append(live.GitRootCommits, c.(string))
					}
				}
				if vu, ok := laMap["volume_uuid"].(string); ok {
					live.VolumeUUID = vu
				}
				if hs, ok := laMap["hardware_serial"].(string); ok {
					live.HardwareSerial = hs
				}
				if err := CheckCarrierAnchors(*ent.Genesis.Anchors, live); err != nil {
					assertVectorError(t, v, err)
					continue
				}
			}
			if assertVectorError(t, v, nil) {
				continue
			}
			if wantID, ok := v.Expect["entity_id"].(string); ok && ent.EntityID != wantID {
				t.Fatalf("%s: entity_id=%q want %q", v.ID, ent.EntityID, wantID)
			}
			if wantExtraRaw, ok := v.Expect["extra_keys"].([]any); ok {
				wantExtra := make([]string, 0, len(wantExtraRaw))
				for _, x := range wantExtraRaw {
					wantExtra = append(wantExtra, x.(string))
				}
				gotExtra := make([]string, 0, len(ent.Extra))
				for k := range ent.Extra {
					gotExtra = append(gotExtra, k)
				}
				slices.Sort(gotExtra)
				if !slices.Equal(gotExtra, wantExtra) {
					t.Fatalf("%s: extra_keys=%v want %v", v.ID, gotExtra, wantExtra)
				}
			}
		}
	})

	t.Run("unicode", func(t *testing.T) {
		vecs := loadVectors(t, "unicode")
		for _, v := range vecs {
			text := v.Input["text"].(string)
			if op, _ := v.Input["op"].(string); op == "nfc" {
				got := NormalizeNFC(text)
				if want := v.Expect["nfc"].(string); got != want {
					t.Fatalf("%s (%s): NormalizeNFC=%q want %q", v.ID, v.Description, got, want)
				}
				continue
			}
			escaped, tags := NormalizeInvisibleUnicode(text)
			detTags, hasWarn := DetectInvisibleUnicode(text)
			if wantEsc := v.Expect["escaped"].(string); escaped != wantEsc {
				t.Fatalf("%s (%s): escaped=%q want %q", v.ID, v.Description, escaped, wantEsc)
			}
			wantTagsRaw, _ := v.Expect["normalized"].([]any)
			wantTags := make([]string, 0, len(wantTagsRaw))
			for _, x := range wantTagsRaw {
				wantTags = append(wantTags, x.(string))
			}
			if !slices.Equal(tags, wantTags) {
				t.Fatalf("%s: normalized=%v want %v", v.ID, tags, wantTags)
			}
			if !slices.Equal(detTags, wantTags) {
				t.Fatalf("%s: DetectInvisibleUnicode tags=%v want %v", v.ID, detTags, wantTags)
			}
			wantWarn, _ := v.Expect["warning"].(string)
			gotWarn := ""
			if hasWarn {
				gotWarn = WarnInvisibleUnicode
			}
			if gotWarn != wantWarn {
				t.Fatalf("%s: warning=%q want %q", v.ID, gotWarn, wantWarn)
			}
		}
	})
}

func TestSpecVectorsPythonVerifierAndRegistries(t *testing.T) {
	root := repoRootDir(t)
	scriptPath := filepath.Join(root, "verifiers", "python", "sbverify.py")
	vectorsDir := filepath.Join(root, "spec", "vectors")

	// 1. Enforce <= 650 physical lines on readable PEP-8 verifiers/python/sbverify.py.
	pyRaw, err := os.ReadFile(scriptPath)
	if err != nil {
		t.Fatalf("read sbverify.py: %v", err)
	}
	lineCount := bytes.Count(pyRaw, []byte("\n"))
	if len(pyRaw) > 0 && pyRaw[len(pyRaw)-1] != '\n' {
		lineCount++
	}
	if lineCount > 650 {
		t.Fatalf("verifiers/python/sbverify.py has %d lines; hard limit is <= 650", lineCount)
	}

	// 2. Verify all 3 normative JSON registries parse cleanly.
	for _, name := range []string{"kinds.json", "domain_tags.json", "errors.json"} {
		regRaw, err := os.ReadFile(filepath.Join(root, "spec", "registry", name))
		if err != nil {
			t.Fatalf("read spec/registry/%s: %v", name, err)
		}
		var doc map[string]any
		if err := json.Unmarshal(regRaw, &doc); err != nil {
			t.Fatalf("parse spec/registry/%s: %v", name, err)
		}
		if len(doc) == 0 {
			t.Fatalf("spec/registry/%s is empty", name)
		}
	}

	// 3. Discover all golden vector IDs in Go (asserting >=349 unique IDs and zero duplicates)
	// and execute independent Python Reader-L1 verifier, asserting 100% pass count == Go count.
	var vectorFiles []string
	if wErr := filepath.WalkDir(vectorsDir, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !d.IsDir() && strings.HasSuffix(d.Name(), ".json") {
			vectorFiles = append(vectorFiles, p)
		}
		return nil
	}); wErr != nil || len(vectorFiles) == 0 {
		t.Fatalf("discover spec/vectors/**/*.json: %v (count=%d)", wErr, len(vectorFiles))
	}
	seenIDs := make(map[string]string, 360)
	for _, vf := range vectorFiles {
		raw, rErr := os.ReadFile(vf)
		if rErr != nil {
			t.Fatalf("read %s: %v", vf, rErr)
		}
		var items []struct {
			ID string `json:"id"`
		}
		if jErr := json.Unmarshal(raw, &items); jErr != nil {
			var wrapped struct {
				Vectors []struct {
					ID string `json:"id"`
				} `json:"vectors"`
			}
			if wErr := json.Unmarshal(raw, &wrapped); wErr != nil {
				t.Fatalf("parse %s: %v", vf, jErr)
			}
			items = wrapped.Vectors
		}
		for _, v := range items {
			if strings.TrimSpace(v.ID) == "" {
				t.Fatalf("empty vector id in %s", vf)
			}
			if prev, dup := seenIDs[v.ID]; dup {
				t.Fatalf("duplicate vector id %q across %s and %s", v.ID, prev, vf)
			}
			seenIDs[v.ID] = filepath.Base(vf)
		}
	}
	if len(seenIDs) < 349 {
		t.Fatalf("expected >= 349 unique golden vectors in spec/vectors, found %d", len(seenIDs))
	}

	runner := safeexec.SystemRunner{}
	out, err := runner.Run(context.Background(), safeexec.Request{
		Op:      safeexec.OpPythonVerifier,
		Args:    []string{scriptPath, "--vectors", vectorsDir},
		Timeout: 10 * time.Second,
	})
	if err != nil {
		t.Fatalf("sbverify.py --vectors failed: %v\nstdout:\n%s\nstderr:\n%s", err, string(out.Stdout), out.Stderr)
	}
	summary := strings.TrimSpace(string(out.Stdout))
	// Expected format: "sbverify: N/N vectors passed"
	parts := strings.Fields(summary)
	if len(parts) < 2 {
		t.Fatalf("unexpected sbverify output: %q", summary)
	}
	counts := strings.Split(parts[1], "/")
	if len(counts) != 2 || counts[0] != counts[1] {
		t.Fatalf("sbverify did not pass 100%% of vectors: %q", summary)
	}
	total, err := strconv.Atoi(counts[1])
	if err != nil || total < 349 || total != len(seenIDs) {
		t.Fatalf("expected sbverify total == Go discovered %d (>= 349), got %d (%q)", len(seenIDs), total, summary)
	}

	// 4. Cross-check Go-minted Standard 1.0 FORMAT + bio.json via sbverify.py --ledger.
	ledgerDir := filepath.Join(t.TempDir(), ".sula-bio")
	if err := os.MkdirAll(ledgerDir, 0o700); err != nil {
		t.Fatal(err)
	}
	fmtBytes, err := MarshalFormatGate(FormatGate{Read: 1, Write: 1})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(ledgerDir, FormatFileName), fmtBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	ent, bioBytes, err := NewEntityV1(NewEntityV1Options{
		InitialName: "cross-verify-entity",
		Kind:        "project",
		CreatedAt:   "2026-12-09T00:00:00Z",
		Nonce:       strings.Repeat("5a", 32),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(ledgerDir, "bio.json"), bioBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	ledgerOut, err := runner.Run(context.Background(), safeexec.Request{
		Op:      safeexec.OpPythonVerifier,
		Args:    []string{scriptPath, "--ledger", ledgerDir},
		Timeout: 10 * time.Second,
	})
	if err != nil {
		t.Fatalf("sbverify.py --ledger failed: %v\nstdout:\n%s\nstderr:\n%s", err, string(ledgerOut.Stdout), ledgerOut.Stderr)
	}
	var ledgerRes map[string]any
	if err := json.Unmarshal(ledgerOut.Stdout, &ledgerRes); err != nil {
		t.Fatalf("parse sbverify --ledger json: %v (%s)", err, string(ledgerOut.Stdout))
	}
	if gotID, _ := ledgerRes["entity_id"].(string); gotID != ent.EntityID {
		t.Fatalf("sbverify --ledger entity_id=%q want %q", gotID, ent.EntityID)
	}
}

// TestSpecVectorsGoWP2Paths executes 100% of spec/vectors/paths/vectors.json
// against the Go WP2 cross-platform path, RFC 8089 URI, fs_safety, racy_clean,
// and FAT/exFAT posix_perms implementations in internal/store.
func TestSpecVectorsGoWP2Paths(t *testing.T) {
	vecs := loadVectors(t, "paths")
	for _, v := range vecs {
		op, _ := v.Input["op"].(string)
		switch op {
		case "file_uri":
			osName, _ := v.Input["os"].(string)
			uri, _ := v.Input["uri"].(string)
			got, err := store.ParseFileURIForOS(uri, osName)
			if assertVectorError(t, v, err) {
				continue
			}
			want, _ := v.Expect["result"].(string)
			if got != want {
				t.Fatalf("%s (%s): ParseFileURIForOS(%q, %q) = %q, want %q", v.ID, v.Description, uri, osName, got, want)
			}
		case "rel_anchor":
			raw, _ := v.Input["path"].(string)
			mode, _ := v.Input["mode"].(string)
			got, err := store.NormalizeRelAnchor(raw, mode == "canonical")
			if assertVectorError(t, v, err) {
				continue
			}
			want, _ := v.Expect["result"].(string)
			if got != want {
				t.Fatalf("%s (%s): NormalizeRelAnchor(%q, canonical=%v) = %q, want %q", v.ID, v.Description, raw, mode == "canonical", got, want)
			}
		case "fs_safety":
			isSym, _ := v.Input["is_symlink"].(bool)
			nlink := uint64(1)
			if n, ok := v.Input["nlink"].(float64); ok {
				nlink = uint64(n)
			}
			esc, _ := v.Input["escapes_root"].(bool)
			err := store.CheckFileSafety(isSym, nlink, esc)
			if assertVectorError(t, v, err) {
				continue
			}
			if want, _ := v.Expect["result"].(string); want != "ok" {
				t.Fatalf("%s: expected %q, got ok", v.ID, want)
			}
		case "racy_clean":
			mtime := time.Unix(int64(v.Input["mtime"].(float64)), 0).UTC()
			built := time.Unix(int64(v.Input["cache_built_at"].(float64)), 0).UTC()
			winSec := int64(3)
			if w, ok := v.Input["window_sec"].(float64); ok {
				winSec = int64(w)
			}
			reverify := store.NeedsRacyRecheck(mtime, built, time.Duration(winSec)*time.Second)
			got := "cached"
			if reverify {
				got = "reverify"
			}
			want, _ := v.Expect["result"].(string)
			if got != want {
				t.Fatalf("%s (%s): NeedsRacyRecheck = %q, want %q", v.ID, v.Description, got, want)
			}
		case "posix_perms":
			permClass, _ := v.Input["perm_class"].(string)
			mode, _ := v.Input["mode"].(string)
			res, err := store.EvaluatePOSIXPermPolicy(permClass, mode)
			if assertVectorError(t, v, err) {
				continue
			}
			wantMap, _ := v.Expect["result"].(map[string]any)
			if wantW, ok := wantMap["writable"].(bool); ok && res.Writable != wantW {
				t.Fatalf("%s: writable=%v want %v", v.ID, res.Writable, wantW)
			}
			if wantWarn, ok := wantMap["warning"].(string); ok && res.Warning != wantWarn {
				t.Fatalf("%s: warning=%q want %q", v.ID, res.Warning, wantWarn)
			}
		default:
			t.Fatalf("%s: unknown paths op %q", v.ID, op)
		}
	}
}

func loadVectorsUseNumber(t *testing.T, cat string) []specVector {
	t.Helper()
	p := filepath.Join(repoRootDir(t), "spec", "vectors", cat, "vectors.json")
	raw, err := os.ReadFile(p)
	if err != nil {
		t.Fatalf("read vectors %s: %v", cat, err)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var out []specVector
	if err := dec.Decode(&out); err != nil {
		t.Fatalf("parse vectors %s: %v", cat, err)
	}
	for i := range out {
		out[i].Input = normalizeVectorMap(out[i].Input)
		out[i].Expect = normalizeVectorMap(out[i].Expect)
	}
	return out
}

func normalizeVectorMap(m map[string]any) map[string]any {
	if m == nil {
		return nil
	}
	out := make(map[string]any, len(m))
	for k, v := range m {
		out[k] = normalizeVectorVal(v)
	}
	return out
}

func normalizeVectorVal(v any) any {
	switch x := v.(type) {
	case json.Number:
		s := x.String()
		if !strings.ContainsAny(s, ".eE") {
			if n, err := strconv.ParseInt(s, 10, 64); err == nil {
				return n
			}
		}
		if f, err := strconv.ParseFloat(s, 64); err == nil {
			return f
		}
		return s
	case map[string]any:
		return normalizeVectorMap(x)
	case []any:
		out := make([]any, len(x))
		for i, item := range x {
			out[i] = normalizeVectorVal(item)
		}
		return out
	default:
		return v
	}
}

func vecStringSlice(v any) []string {
	arr, ok := v.([]any)
	if !ok {
		return nil
	}
	out := make([]string, 0, len(arr))
	for _, x := range arr {
		if s, ok := x.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

func vecStringMap(v any) map[string]string {
	m, ok := v.(map[string]any)
	if !ok {
		return nil
	}
	out := make(map[string]string, len(m))
	for k, val := range m {
		if s, ok := val.(string); ok {
			out[k] = s
		}
	}
	return out
}

func vecControllerSet(v any) map[string]bool {
	list := vecStringSlice(v)
	if len(list) == 0 {
		return nil
	}
	out := make(map[string]bool, len(list))
	for _, s := range list {
		out[s] = true
	}
	return out
}

func vecVerifyTombstones(v any, ctrls map[string]bool, pubkeys map[string]string) ([]ErasureV1, error) {
	arr, ok := v.([]any)
	if !ok {
		return nil, nil
	}
	out := make([]ErasureV1, 0, len(arr))
	for _, item := range arr {
		m, ok := item.(map[string]any)
		if !ok {
			return nil, fail("E_INVALID_REQUEST", "tombstone must be object")
		}
		er, err := VerifyErasureV1Map(m, ctrls, pubkeys)
		if err != nil {
			return nil, err
		}
		out = append(out, er)
	}
	return out, nil
}

// TestSpecVectorsGoWP3 executes 100% of WP3 golden vectors:
// entry (62), grease (22), purge (26), laws-merge (36), sessions (26),
// plus trust sshsig & fido_gate vectors.
func TestSpecVectorsGoWP3(t *testing.T) {
	runEntryCategory := func(t *testing.T, cat string) {
		vecs := loadVectorsUseNumber(t, cat)
		for _, v := range vecs {
			op, _ := v.Input["op"].(string)
			if op == "" {
				op = "entry"
			}
			ctrls := vecControllerSet(v.Input["controllers"])
			pubkeys := vecStringMap(v.Input["pubkeys"])

			switch op {
			case "erasure":
				tMap, _ := v.Input["tombstone"].(map[string]any)
				_, err := VerifyErasureV1Map(tMap, ctrls, pubkeys)
				if assertVectorError(t, v, err) {
					continue
				}
			case "replay":
				eid, _ := v.Input["eid"].(string)
				ns, _ := v.Input["ns"].(string)
				k, _ := v.Input["K"].(string)
				eOp, _ := v.Input["E_op"].(map[string]any)
				cObj, _ := v.Input["C"].(map[string]any)
				var onDisk []EntryV4
				if od, ok := v.Input["on_disk"].(map[string]any); ok && od != nil {
					rec := EntryV4{}
					rec.Erased, _ = od["erased"].(bool)
					rec.Salt, _ = od["salt"].(string)
					if rec.Salt != "" {
						rec.SaltBytes, _ = hex.DecodeString(rec.Salt)
					}
					rec.OpDigest, _ = od["op_digest"].(string)
					onDisk = []EntryV4{rec}
				}
				dec, err := EvaluateReplayV4(eid, ns, k, cObj, eOp, onDisk)
				if assertVectorError(t, v, err) {
					continue
				}
				if wantState, _ := v.Expect["state"].(string); string(dec.State) != wantState {
					t.Fatalf("%s (%s): replay state=%q want %q", v.ID, v.Description, dec.State, wantState)
				}
				if wantHK, _ := v.Expect["hk"].(string); dec.HK != wantHK {
					t.Fatalf("%s (%s): replay hk=%q want %q", v.ID, v.Description, dec.HK, wantHK)
				}
			case "fold":
				eid, _ := v.Input["eid"].(string)
				rawEntries := vecStringSlice(v.Input["entries"])
				opts := VerifyEntryV4Options{
					ExpectedEID: eid,
					Controllers: ctrls,
					PubKeys:     pubkeys,
				}
				if rawTS, exists := v.Input["tombstones"]; exists && rawTS != nil {
					tombstones, err := vecVerifyTombstones(rawTS, ctrls, pubkeys)
					if err != nil {
						assertVectorError(t, v, err)
						continue
					}
					if tombstones == nil {
						tombstones = []ErasureV1{}
					}
					opts.Tombstones = tombstones
				}
				parsed := make([]EntryV4, 0, len(rawEntries))
				var parseErr error
				for _, m := range rawEntries {
					rec, err := ParseEntryV4([]byte(m), opts)
					if err != nil {
						parseErr = err
						break
					}
					parsed = append(parsed, rec)
				}
				if assertVectorError(t, v, parseErr) {
					continue
				}
				fold := FoldEntriesV4(parsed)
				wantActive := vecStringSlice(v.Expect["active"])
				wantSup := vecStringSlice(v.Expect["superseded"])
				wantCont := vecStringSlice(v.Expect["contested"])
				wantWarns := vecStringSlice(v.Expect["warnings"])
				if !slices.Equal(fold.Active, wantActive) {
					t.Fatalf("%s (%s): active=%v want %v", v.ID, v.Description, fold.Active, wantActive)
				}
				if !slices.Equal(fold.Superseded, wantSup) {
					t.Fatalf("%s (%s): superseded=%v want %v", v.ID, v.Description, fold.Superseded, wantSup)
				}
				if !slices.Equal(fold.Contested, wantCont) {
					t.Fatalf("%s (%s): contested=%v want %v", v.ID, v.Description, fold.Contested, wantCont)
				}
				if !slices.Equal(fold.Warnings, wantWarns) {
					t.Fatalf("%s (%s): warnings=%v want %v", v.ID, v.Description, fold.Warnings, wantWarns)
				}
			case "session_purge":
				eid, _ := v.Input["eid"].(string)
				sid, _ := v.Input["sid"].(string)
				tombstones, err := vecVerifyTombstones(v.Input["tombstones"], ctrls, pubkeys)
				if err != nil {
					if assertVectorError(t, v, err) {
						continue
					}
				}
				if tombstones == nil {
					tombstones = []ErasureV1{}
				}
				rawLines, _ := v.Input["lines"].([]any)
				lines := make([][]byte, 0, len(rawLines))
				for _, item := range rawLines {
					switch x := item.(type) {
					case string:
						lines = append(lines, []byte(x))
					default:
						b, _ := MarshalJCS(x, false)
						lines = append(lines, b)
					}
				}
				ps, err := VerifySessionLinesV2(lines, eid, sid, VerifySessionV2Options{
					Tombstones:  tombstones,
					Controllers: ctrls,
					PubKeys:     pubkeys,
				})
				if assertVectorError(t, v, err) {
					continue
				}
				if wantHead, _ := v.Expect["head"].(string); ps.Head != wantHead {
					t.Fatalf("%s (%s): head=%q want %q", v.ID, v.Description, ps.Head, wantHead)
				}
				if wantTurns, ok := v.Expect["turns"].(int64); ok && int64(len(ps.Turns)) != wantTurns {
					t.Fatalf("%s (%s): turns=%d want %d", v.ID, v.Description, len(ps.Turns), wantTurns)
				}
			case "entry":
				eid, _ := v.Input["eid"].(string)
				rawStr, _ := v.Input["raw"].(string)
				opts := VerifyEntryV4Options{
					ExpectedEID: eid,
					Controllers: ctrls,
					PubKeys:     pubkeys,
				}
				if rawTS, exists := v.Input["tombstones"]; exists && rawTS != nil {
					ts, err := vecVerifyTombstones(rawTS, ctrls, pubkeys)
					if err != nil {
						if assertVectorError(t, v, err) {
							continue
						}
					}
					if ts == nil {
						ts = []ErasureV1{}
					}
					opts.Tombstones = ts
				}
				rec, err := ParseEntryV4([]byte(rawStr), opts)
				if assertVectorError(t, v, err) {
					continue
				}
				if wantID, _ := v.Expect["id"].(string); rec.ID != wantID {
					t.Fatalf("%s (%s): id=%q want %q", v.ID, v.Description, rec.ID, wantID)
				}
				if wantSeal, _ := v.Expect["seal"].(string); rec.Seal != wantSeal {
					t.Fatalf("%s (%s): seal=%q want %q", v.ID, v.Description, rec.Seal, wantSeal)
				}
				if wantErased, ok := v.Expect["erased"].(bool); ok && rec.Erased != wantErased {
					t.Fatalf("%s (%s): erased=%v want %v", v.ID, v.Description, rec.Erased, wantErased)
				}
			default:
				t.Fatalf("%s: unknown op %q", v.ID, op)
			}
		}
	}

	t.Run("entry", func(t *testing.T) { runEntryCategory(t, "entry") })
	t.Run("grease", func(t *testing.T) { runEntryCategory(t, "grease") })
	t.Run("purge", func(t *testing.T) { runEntryCategory(t, "purge") })

	t.Run("laws-merge", func(t *testing.T) {
		vecs := loadVectorsUseNumber(t, "laws-merge")
		for _, v := range vecs {
			op, _ := v.Input["op"].(string)
			ctrls := vecControllerSet(v.Input["controllers"])
			pubkeys := vecStringMap(v.Input["pubkeys"])
			requireFIDO, _ := v.Input["require_fido"].(bool)
			rawEvs, _ := v.Input["events"].([]any)
			wrappers := make([]LawEventWrapper, 0, len(rawEvs))
			for _, item := range rawEvs {
				if m, ok := item.(map[string]any); ok {
					w := LawEventWrapper{}
					w.Event, _ = m["event"].(map[string]any)
					w.EventHash, _ = m["event_hash"].(string)
					w.Sig, _ = m["sig"].(string)
					wrappers = append(wrappers, w)
				}
			}

			if op == "cas_check" {
				dag, err := EvaluateLawsDAG(wrappers, LawsVerifyOptions{})
				if err != nil {
					assertVectorError(t, v, err)
					continue
				}
				lid, _ := v.Input["law_id"].(string)
				expRev, _ := v.Input["expect_rev"].(string)
				err = CheckLawCAS(dag, lid, expRev)
				if assertVectorError(t, v, err) {
					continue
				}
				st := dag.Laws[lid]
				if wantRev, _ := v.Expect["expect_rev"].(string); st.ExpectRev != wantRev {
					t.Fatalf("%s (%s): expect_rev=%q want %q", v.ID, v.Description, st.ExpectRev, wantRev)
				}
				continue
			}

			dag, err := EvaluateLawsDAG(wrappers, LawsVerifyOptions{
				Controllers: ctrls,
				PubKeys:     pubkeys,
				RequireFIDO: requireFIDO,
			})
			if assertVectorError(t, v, err) {
				continue
			}
			if _, ok := v.Expect["proposals"]; ok {
				wantProps := vecStringSlice(v.Expect["proposals"])
				if !slices.Equal(dag.Proposals, wantProps) {
					t.Fatalf("%s (%s): proposals=%v want %v", v.ID, v.Description, dag.Proposals, wantProps)
				}
			}
			if _, ok := v.Expect["audit_order"]; ok {
				wantOrder := vecStringSlice(v.Expect["audit_order"])
				if !slices.Equal(dag.AuditOrder, wantOrder) {
					t.Fatalf("%s (%s): audit_order=%v want %v", v.ID, v.Description, dag.AuditOrder, wantOrder)
				}
			}
			if _, ok := v.Expect["warnings"]; ok {
				wantWarns := vecStringSlice(v.Expect["warnings"])
				if !slices.Equal(dag.Warnings, wantWarns) {
					t.Fatalf("%s (%s): warnings=%v want %v", v.ID, v.Description, dag.Warnings, wantWarns)
				}
			}
			if wantLaws, ok := v.Expect["laws"].(map[string]any); ok {
				if len(dag.Laws) != len(wantLaws) {
					t.Fatalf("%s (%s): len(laws)=%d want %d", v.ID, v.Description, len(dag.Laws), len(wantLaws))
				}
				for lid, wRaw := range wantLaws {
					wm := wRaw.(map[string]any)
					got, ok := dag.Laws[lid]
					if !ok {
						t.Fatalf("%s (%s): missing law %s", v.ID, v.Description, lid)
					}
					if got.Status != wm["status"].(string) {
						t.Fatalf("%s (%s): law %s status=%q want %q", v.ID, v.Description, lid, got.Status, wm["status"])
					}
					if !slices.Equal(got.Frontier, vecStringSlice(wm["frontier"])) {
						t.Fatalf("%s (%s): law %s frontier=%v want %v", v.ID, v.Description, lid, got.Frontier, wm["frontier"])
					}
					if got.ExpectRev != wm["expect_rev"].(string) {
						t.Fatalf("%s (%s): law %s expect_rev=%q want %q", v.ID, v.Description, lid, got.ExpectRev, wm["expect_rev"])
					}
					if !slices.Equal(got.Texts, vecStringSlice(wm["texts"])) {
						t.Fatalf("%s (%s): law %s texts=%v want %v", v.ID, v.Description, lid, got.Texts, wm["texts"])
					}
				}
			}
		}
	})

	t.Run("sessions", func(t *testing.T) {
		vecs := loadVectorsUseNumber(t, "sessions")
		for _, v := range vecs {
			eid, _ := v.Input["eid"].(string)
			sid, _ := v.Input["sid"].(string)
			pubkeys := vecStringMap(v.Input["pubkeys"])
			opts := VerifySessionV2Options{PubKeys: pubkeys}
			if rawTS, exists := v.Input["tombstones"]; exists && rawTS != nil {
				tombstones, err := vecVerifyTombstones(rawTS, nil, pubkeys)
				if err != nil {
					assertVectorError(t, v, err)
					continue
				}
				if tombstones == nil {
					tombstones = []ErasureV1{}
				}
				opts.Tombstones = tombstones
			}
			var ps ParsedSession
			var err error
			if rawNDJSON, ok := v.Input["raw_ndjson"].(string); ok {
				ps, err = ParseSessionFileWithOptions([]byte(rawNDJSON), eid, sid, opts)
			} else {
				rawLines, _ := v.Input["lines"].([]any)
				lines := make([][]byte, 0, len(rawLines))
				for _, item := range rawLines {
					switch x := item.(type) {
					case string:
						lines = append(lines, []byte(x))
					default:
						b, _ := MarshalJCS(x, false)
						lines = append(lines, b)
					}
				}
				ps, err = VerifySessionLinesV2(lines, eid, sid, opts)
			}
			if assertVectorError(t, v, err) {
				continue
			}
			if wantHead, _ := v.Expect["head"].(string); ps.Head != wantHead {
				t.Fatalf("%s (%s): head=%q want %q", v.ID, v.Description, ps.Head, wantHead)
			}
			if wantTurns, ok := v.Expect["turns"].(int64); ok && int64(len(ps.Turns)) != wantTurns {
				t.Fatalf("%s (%s): turns=%d want %d", v.ID, v.Description, len(ps.Turns), wantTurns)
			}
		}
	})

	t.Run("trust_sshsig_and_fido_gate", func(t *testing.T) {
		vecs := loadVectorsUseNumber(t, "trust")
		for _, v := range vecs {
			op, _ := v.Input["op"].(string)
			switch op {
			case "sshsig":
				sig, _ := v.Input["sig"].(string)
				payload, _ := v.Input["payload"].(string)
				ns, _ := v.Input["namespace"].(string)
				pk, _ := v.Input["pubkey"].(string)
				err := VerifySSHSIG(sig, []byte(payload), ns, pk)
				if assertVectorError(t, v, err) {
					continue
				}
			case "fido_gate":
				reqFido, _ := v.Input["require_fido"].(bool)
				pk, _ := v.Input["pubkey"].(string)
				var err error
				if reqFido && !IsFIDOSSHPubKey(pk) {
					err = fail("E_BAD_SIGNATURE", "FIDO hardware key required")
				}
				if assertVectorError(t, v, err) {
					continue
				}
			}
		}
	})
}
