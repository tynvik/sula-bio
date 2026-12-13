package main

import (
	"bufio"
	"debug/elf"
	"debug/macho"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/tynvik/sula-bio/internal/safeexec"
)

var releaseTargets = []struct{ goos, goarch string }{{"darwin", "arm64"}, {"darwin", "amd64"}, {"linux", "amd64"}, {"linux", "arm64"}}

func goBinaryPath() string {
	name := "go"
	if runtime.GOOS == "windows" {
		name = "go.exe"
	}
	return filepath.Join(runtime.GOROOT(), "bin", name)
}

func releaseBinaryName(goos, goarch string) string {
	name := "sula-bio-" + goos + "-" + goarch
	if goos == "windows" {
		name += ".exe"
	}
	return name
}

var (
	distOnce sync.Once
	distPath string
	distErr  error
)

func TestMain(m *testing.M) {
	code := m.Run()
	if distPath != "" && os.Getenv("SULA_BIO_DIST") == "" {
		_ = os.RemoveAll(distPath)
	}
	os.Exit(code)
}

func startProcess(t *testing.T, dir string, env []string, stdin io.Reader, name string, args ...string) (string, error) {
	t.Helper()
	outFile, err := os.CreateTemp(t.TempDir(), "out-")
	if err != nil {
		t.Fatal(err)
	}
	defer outFile.Close()
	var in *os.File
	if stdin != nil {
		r, w, _ := os.Pipe()
		go func() { io.Copy(w, stdin); w.Close() }()
		in = r
		defer r.Close()
	} else {
		in, _ = os.Open(os.DevNull)
		defer in.Close()
	}
	p, err := os.StartProcess(name, append([]string{name}, args...), &os.ProcAttr{Dir: dir, Env: env, Files: []*os.File{in, outFile, outFile}})
	if err != nil {
		return "", err
	}
	st, err := p.Wait()
	outFile.Seek(0, io.SeekStart)
	raw, _ := io.ReadAll(outFile)
	if err != nil {
		return string(raw), err
	}
	if !st.Success() {
		return string(raw), fmt.Errorf("exit %d", st.ExitCode())
	}
	return string(raw), nil
}

// releaseDist returns the directory holding the four release binaries:
// SULA_BIO_DIST (set by make release) or a fresh CGO_ENABLED=0 build.
func releaseDist(t *testing.T) string {
	t.Helper()
	if d := os.Getenv("SULA_BIO_DIST"); d != "" {
		return d
	}
	distOnce.Do(func() {
		dir, err := os.MkdirTemp("", "sula-bio-dist-")
		if err != nil {
			distErr = err
			return
		}
		goBin := goBinaryPath()
		targets := append([]struct{ goos, goarch string }(nil), releaseTargets...)
		hostIncluded := false
		for _, tgt := range targets {
			if tgt.goos == runtime.GOOS && tgt.goarch == runtime.GOARCH {
				hostIncluded = true
				break
			}
		}
		if !hostIncluded {
			targets = append(targets, struct{ goos, goarch string }{runtime.GOOS, runtime.GOARCH})
		}
		for _, target := range targets {
			env := append(os.Environ(), "CGO_ENABLED=0", "GOOS="+target.goos, "GOARCH="+target.goarch, "GOFLAGS=")
			out := filepath.Join(dir, releaseBinaryName(target.goos, target.goarch))
			if msg, err := startProcess(t, ".", env, nil, goBin, "build", "-trimpath", "-ldflags=-s -w -X main.version=0.3.0-test", "-o", out, "."); err != nil {
				distErr = fmt.Errorf("build %s/%s: %v %s", target.goos, target.goarch, err, msg)
				return
			}
		}
		distPath = dir
	})
	if distErr != nil {
		t.Fatal(distErr)
	}
	return distPath
}

func TestReleaseArtifacts(t *testing.T) {
	dist := releaseDist(t)
	// Pure Go CGO_ENABLED=0 binaries on darwin link only Apple OS system libraries
	// (CoreFoundation and Security are used by Go stdlib crypto/x509 for macOS TLS
	// root verification in `sula-bio upgrade`); Linux binaries remain 100% static ELF.
	allowed := []string{
		"/usr/lib/libSystem.B.dylib",
		"/usr/lib/libresolv.9.dylib",
		"/System/Library/Frameworks/CoreFoundation.framework/Versions/A/CoreFoundation",
		"/System/Library/Frameworks/Security.framework/Versions/A/Security",
	}
	for _, target := range releaseTargets {
		path := filepath.Join(dist, "sula-bio-"+target.goos+"-"+target.goarch)
		switch target.goos {
		case "linux":
			f, err := elf.Open(path)
			if err != nil {
				t.Fatal(err)
			}
			for _, prog := range f.Progs {
				if prog.Type == elf.PT_INTERP {
					t.Fatalf("%s has PT_INTERP", path)
				}
			}
			libs, err := f.ImportedLibraries()
			if err == nil && len(libs) > 0 {
				t.Fatalf("%s DT_NEEDED %v", path, libs)
			}
			if sec := f.Section(".dynamic"); sec != nil {
				t.Fatalf("%s has a dynamic section", path)
			}
			f.Close()
			t.Logf("%s: static ELF %s, no PT_INTERP, no DT_NEEDED", filepath.Base(path), f.Machine)
		case "darwin":
			f, err := macho.Open(path)
			if err != nil {
				t.Fatal(err)
			}
			libs, err := f.ImportedLibraries()
			if err != nil {
				t.Fatal(err)
			}
			for _, lib := range libs {
				if !slices.Contains(allowed, lib) {
					t.Fatalf("%s links %s", path, lib)
				}
			}
			f.Close()
			if target.goarch == runtime.GOARCH && runtime.GOOS == "darwin" {
				if _, err := os.Stat("/usr/bin/otool"); err == nil {
					out, err := startProcess(t, ".", os.Environ(), nil, "/usr/bin/otool", "-L", path)
					if err != nil {
						t.Fatalf("otool: %v %s", err, out)
					}
					for _, line := range strings.Split(strings.TrimSpace(out), "\n")[1:] {
						lib := strings.Fields(strings.TrimSpace(line))[0]
						if !slices.Contains(allowed, lib) {
							t.Fatalf("otool reports %s", lib)
						}
					}
				}
			}
			t.Logf("%s: Mach-O %s links only %v", filepath.Base(path), f.Cpu, libs)
		}
	}
}

type mcpProc struct {
	t     *testing.T
	in    io.WriteCloser
	out   *bufio.Reader
	proc  *os.Process
	id    int
	limit int
}

func startMCP(t *testing.T, bin string, env []string, profile, workspace string) *mcpProc {
	t.Helper()
	inR, inW, _ := os.Pipe()
	outR, outW, _ := os.Pipe()
	p, err := os.StartProcess(bin, []string{bin, "mcp", "--profile", profile, "--workspace", workspace}, &os.ProcAttr{Dir: workspace, Env: env, Files: []*os.File{inR, outW, os.Stderr}})
	if err != nil {
		t.Fatal(err)
	}
	inR.Close()
	outW.Close()
	m := &mcpProc{t: t, in: inW, out: bufio.NewReaderSize(outR, 1<<20), proc: p}
	t.Cleanup(m.close)
	return m
}

func (m *mcpProc) close() {
	if m.in != nil {
		m.in.Close()
		m.in = nil
		m.proc.Wait()
	}
}

func (m *mcpProc) raw(method string, params any) map[string]any {
	m.t.Helper()
	m.id++
	req, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": m.id, "method": method, "params": params})
	if _, err := m.in.Write(append(req, '\n')); err != nil {
		m.t.Fatal(err)
	}
	line, err := m.out.ReadString('\n')
	if err != nil {
		m.t.Fatalf("mcp read: %v", err)
	}
	if m.limit > 0 && len(line) > m.limit {
		m.t.Fatalf("frame %d bytes exceeds %d", len(line), m.limit)
	}
	var res map[string]any
	if err := json.Unmarshal([]byte(line), &res); err != nil {
		m.t.Fatalf("frame %q", line)
	}
	return res
}

func (m *mcpProc) call(name string, args map[string]any) (string, string) {
	m.t.Helper()
	res := m.raw("tools/call", map[string]any{"name": name, "arguments": args})
	r, ok := res["result"].(map[string]any)
	if !ok {
		m.t.Fatalf("%s: %v", name, res)
	}
	text := r["content"].([]any)[0].(map[string]any)["text"].(string)
	if r["isError"].(bool) {
		var p struct {
			Code string `json:"code"`
		}
		json.Unmarshal([]byte(text), &p)
		return text, p.Code
	}
	return text, ""
}

// TestReleaseAcceptanceStory drives the native release binary through the
// eight-step product acceptance story over the CLI and stdio MCP.
func TestReleaseAcceptanceStory(t *testing.T) {
	dist := releaseDist(t)
	bin := filepath.Join(dist, releaseBinaryName(runtime.GOOS, runtime.GOARCH))
	base := t.TempDir()
	home := filepath.Join(base, "home")
	os.MkdirAll(home, 0o700)
	env := []string{
		"HOME=" + home,
		"USERPROFILE=" + home,
		"APPDATA=" + filepath.Join(home, "AppData", "Roaming"),
		"LOCALAPPDATA=" + filepath.Join(home, "AppData", "Local"),
		"SULA_BIO_SYSTEM_ROOT=" + filepath.Join(base, "no-system"),
		"TZ=UTC",
	}
	if runtime.GOOS == "windows" {
		for _, key := range []string{"PATH", "SYSTEMROOT", "WINDIR", "COMSPEC", "ProgramFiles", "ProgramFiles(x86)", "ProgramW6432", "TEMP", "TMP"} {
			if v := os.Getenv(key); v != "" {
				env = append(env, key+"="+v)
			}
		}
	} else {
		env = append(env, "PATH=/usr/bin:/bin")
	}
	sb := func(dir string, stdin io.Reader, args ...string) string {
		t.Helper()
		out, err := startProcess(t, dir, env, stdin, bin, args...)
		if err != nil {
			t.Fatalf("sula-bio %v: %v\n%s", args, err, out)
		}
		return out
	}
	sbCode := func(dir string, args ...string) (string, error) { return startProcess(t, dir, env, nil, bin, args...) }
	// Step 1: host, project (@here, trusted Git) and a local proxy for a volume.
	proj := filepath.Join(base, "telemetry")
	os.MkdirAll(proj, 0o700)
	gitPath, err := safeexec.LookPath("git")
	if err != nil {
		t.Fatalf("git unavailable: %v", err)
	}
	gitEnv := append(os.Environ(), "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL="+os.DevNull, "GIT_AUTHOR_NAME=a", "GIT_AUTHOR_EMAIL=a@example.invalid", "GIT_COMMITTER_NAME=a", "GIT_COMMITTER_EMAIL=a@example.invalid")
	git := func(args ...string) {
		if out, err := startProcess(t, proj, gitEnv, nil, gitPath, args...); err != nil {
			t.Fatalf("git %v: %v %s", args, err, out)
		}
	}
	git("init", "-q", "-b", "main")
	os.WriteFile(filepath.Join(proj, "go.mod"), []byte("module telemetry\n"), 0o600)
	git("add", ".")
	gitEnvDated := append(gitEnv, "GIT_COMMITTER_DATE=2025-06-14T09:12:44Z", "GIT_AUTHOR_DATE=2025-06-14T09:12:44Z")
	if out, err := startProcess(t, proj, gitEnvDated, nil, gitPath, "commit", "-q", "-m", "Initial telemetry module"); err != nil {
		t.Fatalf("commit %v %s", err, out)
	}
	sb(base, nil, "init", "--kind", "machine", "--name", "bench-host", "--no-archaeology")
	hostHead := jsonField(t, sb(base, nil, "--entity", "@host", "--json", "laws", "show"), "laws_head")
	sb(base, nil, "--entity", "@host", "laws", "add", "--expect-head", hostHead, "--op-id", "host-law-0001", "--text", "Never expose SSH on public interfaces", "--why", "host red line")
	sb(proj, nil, "--here", "init", "--trusted-git")
	media := filepath.Join(base, "ext-media")
	os.MkdirAll(media, 0o700)
	proxy := filepath.Join(base, "ext-proxy")
	sb(base, nil, "--home", proxy, "init", "--kind", "volume", "--role-kind", "local_proxy", "--subject", media, "--name", "ext-vol", "--no-git")
	sb(base, nil, "--home", proxy, "register", "--alias", "ext-vol")
	// Step 2: archaeology produced zoned traces; a rerun adds nothing.
	traces := sb(proj, nil, "--entity", "@here", "--json", "recall", "--no-refresh", "--source-type", "observed", "--limit", "50")
	if !strings.Contains(traces, `"value":"2025-06-14T09:12:44Z"`) && !strings.Contains(traces, `"value":"2025-06-14T09:12:44+00:00"`) || !strings.Contains(traces, `"recorded_at":"`) {
		t.Fatalf("trace with original zone missing: %s", traces)
	}
	if created := jsonField(t, sb(proj, nil, "--entity", "@here", "--json", "archaeology", "--apply"), "created"); created != "0" {
		t.Fatalf("archaeology rerun created %s", created)
	}
	// Step 3: MCP full: context/describe, explicit targets, provenance, signals.
	full := startMCP(t, bin, env, "full", proj)
	full.raw("initialize", map[string]any{"protocolVersion": "2025-06-18"})
	ctxText, _ := full.call("bio_context", map[string]any{})
	if !strings.Contains(ctxText, `"@host"`) || !strings.Contains(ctxText, `"@here"`) || !strings.Contains(ctxText, `"ext-vol"`) {
		t.Fatalf("context %s", ctxText)
	}
	desc, _ := full.call("bio_describe", map[string]any{"entity": "@here"})
	if !strings.Contains(desc, "Never expose SSH") {
		t.Fatalf("@here hides @host: %s", desc)
	}
	if _, code := full.call("bio_record", map[string]any{"source_type": "told:agent", "title": "x", "body": "y", "idempotency_key": "story-key-01"}); code != "E_ENTITY_REQUIRED" {
		t.Fatalf("missing entity: %s", code)
	}
	if _, code := full.call("bio_record", map[string]any{"entity": "@here", "source_type": "told:human", "relayed_by": "assistant", "title": "x", "body": "y", "idempotency_key": "story-key-forged"}); code != "E_PROVENANCE" {
		t.Fatalf("MCP told:human should fail with E_PROVENANCE: %s", code)
	}
	recordArgs := map[string]any{"entity": "@here", "kind": "fact", "topic": "operations", "source_type": "told:agent",
		"title": "Bench PSU is 12V", "body": "The bench supply is 12V. Probes draw 2A.", "idempotency_key": "story-key-01"}
	toldText, code := full.call("bio_record", recordArgs)
	if code != "" {
		t.Fatalf("told:agent %s", toldText)
	}
	toldID := jsonField(t, toldText, "id")
	if _, code := full.call("bio_record", map[string]any{"entity": "@here", "source_type": "inferred", "confidence": "likely", "title": "Probe budget is sufficient",
		"body": "Two amps fit the supply.", "evidence_refs": []string{"entry:" + toldID}, "idempotency_key": "story-key-02"}); code != "" {
		t.Fatalf("inferred %s", code)
	}
	signals := []map[string]any{{"source": "psu-sensor", "key": "voltage", "value": 12.02, "unit": "V", "observed_at": "2026-12-01T10:00:00Z", "seq": 1, "is_measured": true},
		{"source": "psu-sensor", "key": "voltage", "value": 11.98, "unit": "V", "observed_at": "2026-12-01T10:01:00Z", "seq": 2, "is_measured": true}}
	if _, code := full.call("bio_signal_ingest", map[string]any{"entity": "ext-vol", "signals": signals}); code != "" {
		t.Fatalf("signal %s", code)
	}
	again, _ := full.call("bio_signal_ingest", map[string]any{"entity": "ext-vol", "signals": signals[:1]})
	if !strings.Contains(again, `"replayed":true`) {
		t.Fatalf("signal replay %s", again)
	}
	signals[0]["value"] = 24
	if _, code := full.call("bio_signal_ingest", map[string]any{"entity": "ext-vol", "signals": signals[:1]}); code != "E_IDEMPOTENCY_CONFLICT" {
		t.Fatalf("tampered signal %s", code)
	}
	full.close()
	// Step 4: readonly is inert; embedded @here defaults to read_refresh=false
	// (no dirty files on describe, explicit observe --apply commits), while
	// local_proxy ext-vol keeps read_refresh=true and commits on full describe.
	hereHome := filepath.Join(proj, ".sula-bio")
	os.WriteFile(filepath.Join(proj, "go.mod"), []byte("module telemetry\n\ngo 1.27\n"), 0o600)
	os.WriteFile(filepath.Join(media, "README.md"), []byte("# external volume\n"), 0o600)
	before := treeHash(t, hereHome)
	proxyBefore := treeHash(t, proxy)
	ro := startMCP(t, bin, env, "readonly", proj)
	if _, code := ro.call("bio_describe", map[string]any{"entity": "@here"}); code != "" {
		t.Fatal(code)
	}
	if _, code := ro.call("bio_describe", map[string]any{"entity": "ext-vol"}); code != "" {
		t.Fatal(code)
	}
	ro.close()
	if treeHash(t, hereHome) != before || treeHash(t, proxy) != proxyBefore {
		t.Fatal("readonly describe wrote to a ledger")
	}
	// Standard 1.0 Read Purity: MCP read calls NEVER write to any ledger (neither @here nor ext-vol).
	full = startMCP(t, bin, env, "full", proj)
	hereDesc, _ := full.call("bio_describe", map[string]any{"entity": "@here"})
	if !strings.Contains(hereDesc, `"refresh":"skipped:read-purity"`) || treeHash(t, hereHome) != before {
		t.Fatalf("@here describe unexpectedly wrote: %s", hereDesc)
	}
	if _, code := full.call("bio_observe", map[string]any{"entity": "@here", "apply": true}); code != "" {
		t.Fatalf("@here observe apply: %s", code)
	}
	obs, _ := full.call("bio_recall", map[string]any{"entity": "@here", "kinds": []string{"observation"}, "include_observations": true, "axis": "recorded", "limit": 1})
	if !strings.Contains(obs, "manifests.go.mod") {
		t.Fatalf("go.mod change not recorded: %s", obs)
	}
	// Read purity also holds for local_proxy ext-vol: bio_describe must NOT mutate it;
	// explicit bio_observe(apply=true) records the README.md change.
	extDesc, _ := full.call("bio_describe", map[string]any{"entity": "ext-vol"})
	if !strings.Contains(extDesc, `"refresh":"skipped:read-purity"`) || treeHash(t, proxy) != proxyBefore {
		t.Fatalf("ext-vol describe violated read purity: %s", extDesc)
	}
	if _, code := full.call("bio_observe", map[string]any{"entity": "ext-vol", "apply": true}); code != "" {
		t.Fatalf("ext-vol observe apply: %s", code)
	}
	volObs, _ := full.call("bio_recall", map[string]any{"entity": "ext-vol", "kinds": []string{"observation"}, "include_observations": true, "axis": "recorded", "limit": 1})
	if !strings.Contains(volObs, "manifests.README.md") {
		t.Fatalf("ext-vol README.md change not recorded: %s", volObs)
	}
	full.close()
	// Step 5: guard proposes only; L1 review promotes.
	entriesBefore, lawsBefore := treeHash(t, filepath.Join(hereHome, "entries")), treeHash(t, filepath.Join(hereHome, "laws.history.jsonl"))
	g := startMCP(t, bin, env, "guard", proj)
	g.limit = 4096
	if _, code := g.call("bio_law_update", map[string]any{"entity": "@here"}); code != "E_GUARD_FORBIDDEN" {
		t.Fatalf("guard law update %s", code)
	}
	if res := g.raw("resources/read", map[string]any{"uri": "sula-bio://entity/@here/laws"}); res["error"] == nil {
		t.Fatal("guard read a resource")
	}
	wiText, _ := g.call("guard_next", map[string]any{"entity": "@here", "task": "extract"})
	if len(wiText) > 900 {
		t.Fatalf("work item %d bytes", len(wiText))
	}
	wi := jsonField(t, wiText, "wi")
	ansText, code := g.call("guard_answer", map[string]any{"entity": "@here", "wi": wi, "span": 1, "t": 2})
	if code != "" {
		t.Fatalf("answer %s", ansText)
	}
	g.close()
	proposal := jsonField(t, ansText, "proposal")
	if treeHash(t, filepath.Join(hereHome, "entries")) != entriesBefore || treeHash(t, filepath.Join(hereHome, "laws.history.jsonl")) != lawsBefore {
		t.Fatal("guard wrote entries or laws")
	}
	full = startMCP(t, bin, env, "full", proj)
	pre, _ := full.call("bio_recall", map[string]any{"entity": "@here", "query": "bench supply"})
	if strings.Contains(pre, proposal) {
		t.Fatal("recall exposed an unreviewed proposal")
	}
	accText, code := full.call("bio_proposals", map[string]any{"entity": "@here", "op": "accept", "id": proposal, "why": "matches the bench log"})
	if code != "" {
		t.Fatalf("accept %s", accText)
	}
	promoted := jsonField(t, accText, "result_entry_id")
	if _, err := os.Stat(filepath.Join(hereHome, "proposals", "decisions", proposal[2:4], "d-"+proposal[2:]+".md")); err != nil {
		t.Fatal("decision file missing")
	}
	inf, _ := full.call("bio_recall", map[string]any{"entity": "@here", "id": promoted})
	if !strings.Contains(inf, `"promoted_from":"`+proposal) || !strings.Contains(inf, `"source_type":"inferred"`) {
		t.Fatalf("promoted entry %s", inf)
	}
	// Step 6: Standard 1.0 DAG law add + per-law expect_rev CAS and recall through law references.
	addLawText, addCode := full.call("bio_law_update", map[string]any{"entity": "@here", "action": "add", "scope": "security",
		"text": "Bench power must stay below the probe rating", "why": "derived from reviewed evidence", "source_refs": []string{"entry:" + promoted}})
	if addCode != "" {
		t.Fatal(addCode)
	}
	addedLawID := jsonField(t, addLawText, "id")
	if _, code := full.call("bio_law_update", map[string]any{"entity": "@here", "action": "edit", "law_id": addedLawID, "expect_rev": "lr4:0000000000000000", "text": "late", "why": "late"}); code != "E_EXPECT_REV" {
		t.Fatalf("stale expect_rev %s", code)
	}
	via, _ := full.call("bio_recall", map[string]any{"entity": "@here", "query": "probe rating"})
	if !strings.Contains(via, `"matched_via":"law:L-`) || !strings.Contains(via, promoted) {
		t.Fatalf("recall via law %s", via)
	}
	full.close()
	// Step 7: derived caches are disposable.
	os.RemoveAll(filepath.Join(hereHome, "local"))
	os.RemoveAll(filepath.Join(hereHome, "views"))
	sb(proj, nil, "--entity", "@here", "views", "rebuild")
	sb(proj, nil, "--entity", "@here", "views", "rebuild", "--check")
	if out, err := sbCode(proj, "--entity", "@here", "doctor"); err != nil {
		t.Fatalf("doctor after cache loss: %v %s", err, out)
	}
	// Step 8: restore the truth layer elsewhere, rebind, replay exactly.
	restored := filepath.Join(base, "restored", ".sula-bio")
	os.MkdirAll(filepath.Dir(restored), 0o700)
	if err := os.CopyFS(restored, os.DirFS(hereHome)); err != nil {
		t.Fatal(err)
	}
	os.RemoveAll(filepath.Join(restored, "local"))
	os.RemoveAll(filepath.Join(restored, "locks"))
	os.RemoveAll(filepath.Join(restored, ".git"))
	fixModes(t, restored)
	os.Rename(hereHome, hereHome+"-lost-disk")
	sb(base, nil, "--home", restored, "register", "--alias", "telemetry")
	sb(base, nil, "--entity", "telemetry", "rebind", "--why", "restored from backup")
	truth := truthHash(t, restored)
	restoredMCP := startMCP(t, bin, env, "full", base)
	replay, code := restoredMCP.call("bio_record", func() map[string]any { recordArgs["entity"] = "telemetry"; return recordArgs }())
	restoredMCP.close()
	if code != "" || !strings.Contains(replay, `"replayed":true`) || jsonField(t, replay, "id") != toldID {
		t.Fatalf("restored replay %s", replay)
	}
	if truthHash(t, restored) != truth {
		t.Fatal("replay wrote new truth files")
	}
	if out, err := sbCode(base, "--entity", "telemetry", "doctor"); err != nil {
		t.Fatalf("doctor on restored ledger: %v %s", err, out)
	}
	t.Logf("eight-step acceptance story passed with %s at %s", filepath.Base(bin), time.Now().UTC().Format(time.RFC3339))
}

func fixModes(t *testing.T, root string) {
	filepath.Walk(root, func(p string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if info.IsDir() {
			return os.Chmod(p, 0o700)
		}
		return os.Chmod(p, 0o600)
	})
}

func truthHash(t *testing.T, root string) string {
	t.Helper()
	var parts []string
	for _, rel := range []string{"bio.json", "laws.history.jsonl", "laws.md", "entries", "proposals", ".gitignore"} {
		if st, err := os.Stat(filepath.Join(root, rel)); err == nil {
			if st.IsDir() {
				parts = append(parts, treeHash(t, filepath.Join(root, rel)))
			} else {
				raw, _ := os.ReadFile(filepath.Join(root, rel))
				parts = append(parts, fmt.Sprintf("%x", raw))
			}
		}
	}
	return strings.Join(parts, "|")
}

func jsonField(t *testing.T, text, field string) string {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal([]byte(text), &m); err != nil {
		t.Fatalf("json %q: %v", text, err)
	}
	var find func(v any) (string, bool)
	find = func(v any) (string, bool) {
		switch x := v.(type) {
		case map[string]any:
			if val, ok := x[field]; ok {
				return fmt.Sprint(val), true
			}
			for _, child := range x {
				if s, ok := find(child); ok {
					return s, true
				}
			}
		case []any:
			for _, child := range x {
				if s, ok := find(child); ok {
					return s, true
				}
			}
		}
		return "", false
	}
	s, ok := find(m)
	if !ok {
		t.Fatalf("field %s missing in %s", field, text)
	}
	return s
}
