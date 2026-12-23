// Package safeexec runs the fixed set of system commands used by Sula Bio.
package safeexec

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/tynvik/sula-bio/internal/redact"
)

type Op uint8

const (
	OpUname Op = iota + 1
	OpSwVers
	OpDF
	OpDiskutilInfoPlist
	OpLsblkJSON
	OpLsofListeners
	OpSSListeners
	OpTailscaleStatus
	OpToolVersion
	OpGitInitMain
	OpGitRevParseHead
	OpGitStatusPorcelain
	OpGitRevListCountUpstream
	OpGitForEachRefTags
	OpGitCatFileTag
	OpGitLogFirstParentPage
	OpSysctl
	OpNetstatListeners
	OpSystemctlServices
	OpGitRemotes
	OpGitLastCommit
	OpGitMergeBase            // merge-base <oid> <local branch>, used to bound git-branch archaeology
	OpGitStatusSubpath        // status --porcelain=v1 scoped to one local relative subpath (e.g. .sula-bio)
	OpVerifyBinary            // sandboxed self-check `<staged-binary> version` prior to atomic upgrade swap
	OpSQLiteAgySummaries      // read-only batched lookup of Antigravity conversation_summaries rows by conversation_id
	OpPythonVerifier          // invoke independent Python Reader-L1 verifier `sbverify.py --vectors|--ledger <dir>`
	OpGitRootCommits          // rev-list --max-parents=0 HEAD (for copy-inheritance anchor check)
	OpGitPathHistory          // log --all -n 1 --format=%H -- <relpath> (for W_PURGE_IN_GIT_HISTORY)
	OpSSHKeygenSign           // ssh-keygen -Y sign -f <key> -n <namespace> (reads payload from stdin, writes SSHSIG to stdout)
	OpSSHKeygenVerify         // ssh-keygen -Y verify -f <allowed_signers> -I <principal> -n <namespace> -s <sig_file> (payload on stdin)
	OpSSHKeygenGenKey         // ssh-keygen -t ed25519 -N "" -C <comment> -f <out_path> (for test/key generation without touching private key bytes)
	OpInstallScript           // sh <repo>/scripts/install.sh <safe installer flags...> (for end-to-end installer verification tests)
	OpVerifyReleaseSyncScript // sh <repo>/scripts/verify-release-sync.sh <safe verification flags...> (for release-sync parity gate tests)
)

type Request struct {
	Op                   Op
	WorkDir              string
	Args                 []string
	Stdin                []byte
	Timeout              time.Duration
	MaxStdout, MaxStderr int
}

type Output struct {
	Stdout              []byte
	Stderr              string
	ExitCode            int
	Truncated, TimedOut bool
	Reason              string
}

type Runner interface {
	Run(context.Context, Request) (Output, error)
}

type SystemRunner struct{}

// LookPath checks fixed trusted system directories. Only Run can execute a command.
func LookPath(name string) (string, error) {
	if name == "" || name == "." || name == ".." || strings.ContainsAny(name, "/\\\x00") {
		return "", errors.New("invalid executable name")
	}
	return lookPathOS(name)
}

var toolVersions = map[string]string{"go": "version", "git": "--version", "python3": "--version", "node": "--version", "rustc": "--version", "docker": "--version"}

var gitPrefix = []string{
	"--no-optional-locks", "-c", "core.fsmonitor=false", "-c", "core.hooksPath=/dev/null",
	"-c", "core.untrackedCache=false", "-c", "protocol.allow=never", "-c", "diff.external=",
	"-c", "filter.lfs.process=", "-c", "filter.lfs.smudge=", "-c", "filter.lfs.clean=",
}

var oidPattern = regexpOID()

func validPage(args []string) bool {
	if len(args) != 2 || !oidPattern.MatchString(args[0]) {
		return false
	}
	n, err := strconv.Atoi(args[1])
	return err == nil && n >= 1 && n <= 201
}

func operation(req Request) (string, []string, error) {
	bad := errors.New("invalid safeexec operation or parameters")
	switch req.Op {
	case OpSwVers:
		if slices.Equal(req.Args, []string{"-productName"}) || slices.Equal(req.Args, []string{"-productVersion"}) {
			return "sw_vers", req.Args, nil
		}
	case OpSysctl:
		if slices.Equal(req.Args, []string{"-n", "hw.memsize"}) || slices.Equal(req.Args, []string{"-n", "kern.boottime"}) {
			return "sysctl", req.Args, nil
		}
	case OpDiskutilInfoPlist:
		if len(req.Args) == 1 && filepath.IsAbs(req.Args[0]) && !strings.ContainsRune(req.Args[0], 0) {
			return "diskutil", []string{"info", "-plist", req.Args[0]}, nil
		}
	case OpToolVersion:
		if len(req.Args) == 1 {
			if flag, ok := toolVersions[req.Args[0]]; ok {
				return req.Args[0], []string{flag}, nil
			}
		}
	case OpGitCatFileTag:
		if len(req.Args) == 1 && oidPattern.MatchString(req.Args[0]) {
			return "git", append(slices.Clone(gitPrefix), "cat-file", "tag", req.Args[0]), nil
		}
	case OpGitMergeBase:
		if len(req.Args) == 2 && oidPattern.MatchString(req.Args[0]) && safeRefName(req.Args[1]) && !strings.HasPrefix(req.Args[1], "-") {
			return "git", append(slices.Clone(gitPrefix), "merge-base", req.Args[0], "refs/heads/"+req.Args[1], "--"), nil
		}
	case OpGitLogFirstParentPage:
		if validPage(req.Args) {
			return "git", append(slices.Clone(gitPrefix), "log", "--first-parent", "--no-show-signature", "--format=%H%x00%P%x00%cI%x00%s", "--max-count="+req.Args[1], req.Args[0], "--"), nil
		}
	case OpGitStatusSubpath:
		if len(req.Args) == 1 && filepath.IsLocal(req.Args[0]) && filepath.Clean(req.Args[0]) == req.Args[0] &&
			!strings.HasPrefix(req.Args[0], "-") && !strings.ContainsRune(req.Args[0], 0) {
			return "git", append(slices.Clone(gitPrefix), "status", "--porcelain=v1", "--untracked-files=all", "--ignore-submodules=all", "--", req.Args[0]), nil
		}
	case OpGitPathHistory:
		if len(req.Args) == 1 && filepath.IsLocal(req.Args[0]) && filepath.Clean(req.Args[0]) == req.Args[0] &&
			!strings.HasPrefix(req.Args[0], "-") && !strings.ContainsRune(req.Args[0], 0) {
			return "git", append(slices.Clone(gitPrefix), "log", "--all", "-n", "1", "--no-show-signature", "--format=%H", "--", req.Args[0]), nil
		}
	case OpVerifyBinary:
		return "", nil, errors.New("OpVerifyBinary disabled: upgrade verifies staged binaries statically without execution")
	case OpSQLiteAgySummaries:
		if args, ok := buildSQLiteAgySummariesArgs(req.Args); ok {
			return "sqlite3", args, nil
		}
	case OpPythonVerifier:
		if args, ok := buildPythonVerifierArgs(req.Args); ok {
			return "python3", args, nil
		}
	case OpSSHKeygenSign:
		if args, ok := buildSSHKeygenSignArgs(req.Args); ok {
			return "ssh-keygen", args, nil
		}
	case OpSSHKeygenVerify:
		if args, ok := buildSSHKeygenVerifyArgs(req.Args); ok {
			return "ssh-keygen", args, nil
		}
	case OpSSHKeygenGenKey:
		if args, ok := buildSSHKeygenGenKeyArgs(req.Args); ok {
			return "ssh-keygen", args, nil
		}
	case OpInstallScript:
		if args, ok := buildInstallScriptArgs(req.Args); ok {
			return "sh", args, nil
		}
	case OpVerifyReleaseSyncScript:
		if args, ok := buildVerifyReleaseSyncScriptArgs(req.Args); ok {
			return "sh", args, nil
		}
	default:
		if len(req.Args) != 0 {
			return "", nil, bad
		}
		if op, found := fixedCommands[req.Op]; found {
			args := op.args
			if op.bin == "git" {
				args = append(slices.Clone(gitPrefix), args...)
			}
			return op.bin, args, nil
		}
	}
	return "", nil, bad
}

var fixedCommands = map[Op]struct {
	bin  string
	args []string
}{
	OpUname:                   {"uname", []string{"-r"}},
	OpDF:                      {"df", dfArgs()},
	OpLsblkJSON:               {"lsblk", []string{"--json", "--bytes", "--output", "NAME,FSTYPE,UUID,SIZE,RO,MOUNTPOINTS"}},
	OpLsofListeners:           {"lsof", []string{"-nP", "-iTCP", "-sTCP:LISTEN"}},
	OpSSListeners:             {"ss", []string{"-ltn"}},
	OpNetstatListeners:        {"netstat", []string{"-ltn"}},
	OpSystemctlServices:       {"systemctl", []string{"list-units", "--type=service", "--state=running", "--no-pager", "--no-legend"}},
	OpTailscaleStatus:         {"tailscale", []string{"status", "--json"}},
	OpGitInitMain:             {"git", []string{"init", "-b", "main", "--template="}},
	OpGitRevParseHead:         {"git", []string{"rev-parse", "--abbrev-ref", "HEAD"}},
	OpGitStatusPorcelain:      {"git", []string{"status", "--porcelain=v1", "--untracked-files=all", "--ignore-submodules=all", "--", ".", ":(exclude).sula-bio"}},
	OpGitRevListCountUpstream: {"git", []string{"rev-list", "--count", "@{u}..HEAD", "--"}},
	OpGitForEachRefTags:       {"git", []string{"for-each-ref", "--count=10001", "--format=%(refname)%00%(objecttype)%00%(objectname)%00%(*objectname)%00%(taggerdate:iso-strict)", "refs/tags/"}},
	OpGitRemotes:              {"git", []string{"remote", "-v"}},
	OpGitLastCommit:           {"git", []string{"log", "-1", "--no-show-signature", "--format=%h %cI %s", "--"}},
	OpGitRootCommits:          {"git", []string{"rev-list", "--max-parents=0", "HEAD"}},
}

type cappedBuffer struct {
	data     bytes.Buffer
	max      int
	overflow *atomic.Bool
	cancel   context.CancelFunc
}

func (b *cappedBuffer) Write(p []byte) (int, error) {
	n := len(p)
	remaining := b.max - b.data.Len()
	if n > remaining {
		_, _ = b.data.Write(p[:remaining])
		b.overflow.Store(true)
		b.cancel()
	} else {
		_, _ = b.data.Write(p)
	}
	return n, nil
}

func limit(requested, ceiling int) int {
	if requested <= 0 || requested > ceiling {
		return ceiling
	}
	return requested
}

func validVerifyBinaryPath(p string) bool {
	if p == "" || !filepath.IsAbs(p) || strings.ContainsRune(p, 0) || filepath.Clean(p) != p {
		return false
	}
	base := filepath.Base(p)
	if !strings.HasPrefix(base, ".sula-bio.upgrade-") || !strings.HasSuffix(base, ".tmp") {
		return false
	}
	st, err := os.Lstat(p)
	if err != nil || !validVerifyBinaryMode(st) {
		return false
	}
	return true
}

func buildPythonVerifierArgs(args []string) ([]string, bool) {
	if len(args) != 3 && len(args) != 5 {
		return nil, false
	}
	script, mode, target := args[0], args[1], args[2]
	if script == "" || !filepath.IsAbs(script) || filepath.Clean(script) != script || strings.ContainsRune(script, 0) {
		return nil, false
	}
	if filepath.Base(script) != "sbverify.py" {
		return nil, false
	}
	if mode != "--vectors" && mode != "--ledger" {
		return nil, false
	}
	if target == "" || !filepath.IsAbs(target) || filepath.Clean(target) != target || strings.ContainsRune(target, 0) {
		return nil, false
	}
	st, err := os.Lstat(script)
	if err != nil || !st.Mode().IsRegular() || st.Mode()&os.ModeSymlink != 0 {
		return nil, false
	}
	if len(args) == 5 {
		if mode != "--ledger" || args[3] != "--private-root" {
			return nil, false
		}
		priv := args[4]
		if priv == "" || !filepath.IsAbs(priv) || filepath.Clean(priv) != priv || strings.ContainsRune(priv, 0) {
			return nil, false
		}
		return []string{script, mode, target, "--private-root", priv}, true
	}
	return []string{script, mode, target}, true
}

var allowedSSHSIGNamespaces = map[string]bool{
	"sula-bio-entry@4":      true,
	"sula-bio-erasure@1":    true,
	"sula-bio-law-event@4":  true,
	"sula-bio-session@2":    true,
	"sula-bio-controller@1": true,
	"sula-bio-bundle@1":     true,
	"sula-bio-release@1":    true,
}

func validAbsNoNull(p string) bool {
	return p != "" && filepath.IsAbs(p) && filepath.Clean(p) == p && !strings.ContainsRune(p, 0) && !strings.HasPrefix(p, "-")
}

// buildSSHKeygenSignArgs validates Args = [keyPath, namespace] and returns
// `ssh-keygen -Y sign -f <keyPath> -n <namespace>` (reading payload from stdin).
func buildSSHKeygenSignArgs(args []string) ([]string, bool) {
	if len(args) != 2 {
		return nil, false
	}
	keyPath, ns := args[0], args[1]
	if !validAbsNoNull(keyPath) || !allowedSSHSIGNamespaces[ns] {
		return nil, false
	}
	return []string{"-Y", "sign", "-f", keyPath, "-n", ns}, true
}

// buildSSHKeygenVerifyArgs validates Args = [allowedSignersPath, principal, namespace, sigPath].
func buildSSHKeygenVerifyArgs(args []string) ([]string, bool) {
	if len(args) != 4 {
		return nil, false
	}
	allowedPath, principal, ns, sigPath := args[0], args[1], args[2], args[3]
	if !validAbsNoNull(allowedPath) || !validAbsNoNull(sigPath) || !allowedSSHSIGNamespaces[ns] {
		return nil, false
	}
	if principal == "" || strings.ContainsAny(principal, " \t\r\n\x00") || strings.HasPrefix(principal, "-") {
		return nil, false
	}
	return []string{"-Y", "verify", "-f", allowedPath, "-I", principal, "-n", ns, "-s", sigPath}, true
}

// buildSSHKeygenGenKeyArgs validates Args = [outPath, comment].
func buildSSHKeygenGenKeyArgs(args []string) ([]string, bool) {
	if len(args) != 2 {
		return nil, false
	}
	outPath, comment := args[0], args[1]
	if !validAbsNoNull(outPath) || strings.ContainsAny(comment, "\r\n\x00") || strings.HasPrefix(comment, "-") {
		return nil, false
	}
	return []string{"-q", "-t", "ed25519", "-N", "", "-C", comment, "-f", outPath}, true
}

// buildInstallScriptArgs validates Args = [scriptPath, flags...] for invoking
// the repository's scripts/install.sh during end-to-end verification tests.
func buildInstallScriptArgs(args []string) ([]string, bool) {
	if len(args) < 1 || len(args) > 12 {
		return nil, false
	}
	script := args[0]
	if !validAbsNoNull(script) || filepath.Base(script) != "install.sh" {
		return nil, false
	}
	st, err := os.Lstat(script)
	if err != nil || !st.Mode().IsRegular() || st.Mode()&os.ModeSymlink != 0 {
		return nil, false
	}
	out := make([]string, 0, len(args))
	out = append(out, script)
	for i := 1; i < len(args); i++ {
		flag := args[i]
		if strings.ContainsRune(flag, 0) {
			return nil, false
		}
		switch flag {
		case "--manifest-url", "--base-url", "--bindir", "--pubkey":
			if i+1 >= len(args) || strings.ContainsRune(args[i+1], 0) {
				return nil, false
			}
			out = append(out, flag, args[i+1])
			i++
		case "--insecure-skip-signature", "--help", "-h":
			out = append(out, flag)
		default:
			return nil, false
		}
	}
	return out, true
}

// buildVerifyReleaseSyncScriptArgs validates Args = [scriptPath, flags...] for invoking
// the repository's scripts/verify-release-sync.sh during verification tests.
func buildVerifyReleaseSyncScriptArgs(args []string) ([]string, bool) {
	if len(args) < 1 || len(args) > 22 {
		return nil, false
	}
	script := args[0]
	if !validAbsNoNull(script) || filepath.Base(script) != "verify-release-sync.sh" {
		return nil, false
	}
	st, err := os.Lstat(script)
	if err != nil || !st.Mode().IsRegular() || st.Mode()&os.ModeSymlink != 0 {
		return nil, false
	}
	out := make([]string, 0, len(args))
	out = append(out, script)
	for i := 1; i < len(args); i++ {
		flag := args[i]
		if strings.ContainsRune(flag, 0) {
			return nil, false
		}
		switch flag {
		case "--site-url", "--github-url", "--github-release-api-url", "--tag", "--expect-version", "--expect-seq", "--site-sig-url", "--github-sig-url", "--grace-hours", "--timeout":
			if i+1 >= len(args) || strings.ContainsRune(args[i+1], 0) {
				return nil, false
			}
			out = append(out, flag, args[i+1])
			i++
		case "--help", "-h":
			out = append(out, flag)
		default:
			return nil, false
		}
	}
	return out, true
}

const maxSQLiteAgyBatchIDs = 500

func validSQLiteConvID(id string) bool {
	if len(id) < 4 || len(id) > 96 {
		return false
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.'
		if !ok {
			return false
		}
	}
	return true
}

// buildSQLiteAgySummariesArgs validates Args = [dbPath, mode, convID1, ...]
// and builds a fixed, SQL-injection-free read-only sqlite3 invocation.
func buildSQLiteAgySummariesArgs(args []string) ([]string, bool) {
	if len(args) < 3 || len(args)-2 > maxSQLiteAgyBatchIDs {
		return nil, false
	}
	dbPath := args[0]
	if dbPath == "" || !filepath.IsAbs(dbPath) || filepath.Clean(dbPath) != dbPath || strings.ContainsRune(dbPath, 0) {
		return nil, false
	}
	if !strings.HasSuffix(filepath.Base(dbPath), ".db") {
		return nil, false
	}
	st, err := os.Lstat(dbPath)
	if err != nil || !st.Mode().IsRegular() || st.Mode()&os.ModeSymlink != 0 {
		return nil, false
	}
	var queryParam string
	switch args[1] {
	case "ro":
		queryParam = "mode=ro"
	case "immutable":
		queryParam = "immutable=1"
	default:
		return nil, false
	}
	ids := args[2:]
	var inList strings.Builder
	for i, id := range ids {
		if !validSQLiteConvID(id) {
			return nil, false
		}
		if i > 0 {
			inList.WriteByte(',')
		}
		inList.WriteByte('\'')
		inList.WriteString(id)
		inList.WriteByte('\'')
	}
	escapedPath := (&url.URL{Path: filepath.ToSlash(dbPath)}).EscapedPath()
	uri := "file://" + escapedPath + "?" + queryParam
	sql := "SELECT conversation_id, title, workspace_uris FROM conversation_summaries WHERE conversation_id IN (" + inList.String() + ")"
	return []string{"-csv", "-cmd", ".timeout 300", uri, sql}, true
}

func (SystemRunner) Run(ctx context.Context, req Request) (Output, error) {
	bin, args, err := operation(req)
	if err != nil {
		return Output{}, err
	}
	if req.WorkDir == "" && (bin != "git" || req.Op == OpToolVersion || req.Op == OpVerifyBinary) {
		req.WorkDir = defaultWorkDir()
	}
	if err := validateWorkDir(req.WorkDir); err != nil {
		return Output{}, err
	}
	var gitDir string
	if bin == "git" && req.Op != OpToolVersion {
		if req.Op == OpGitInitMain {
			if err := allowedInit(req.WorkDir); err != nil {
				return Output{}, err
			}
		} else {
			gitDir, err = checkGit(req.WorkDir)
			if err != nil {
				return Output{Reason: "unsafe-git-config"}, err
			}
		}
	}
	var path string
	if req.Op == OpVerifyBinary {
		path = bin
	} else {
		path, err = LookPath(bin)
		if err != nil {
			return Output{Reason: "command-unavailable"}, err
		}
	}
	timeout := req.Timeout
	if timeout <= 0 {
		timeout = 1500 * time.Millisecond
	}
	ctx, cancel := context.WithTimeout(ctx, min(timeout, 10*time.Second))
	defer cancel()
	home, cleanup, err := emptyHome()
	if err != nil {
		return Output{}, err
	}
	defer cleanup()
	cmd := exec.CommandContext(ctx, path, args...)
	cmd.Dir = req.WorkDir
	cmd.Env = defaultSafeEnv(home)
	if bin == "git" && req.Op != OpToolVersion && req.Op != OpGitInitMain {
		cmd.Env = append(cmd.Env, "GIT_DIR="+gitDir, "GIT_WORK_TREE="+req.WorkDir)
	}
	if req.Op == OpSSHKeygenSign {
		if sock := os.Getenv("SSH_AUTH_SOCK"); sock != "" {
			cmd.Env = append(cmd.Env, "SSH_AUTH_SOCK="+sock)
		}
	}
	if len(req.Stdin) > 0 {
		cmd.Stdin = bytes.NewReader(req.Stdin)
	}
	configureCmdProcessGroup(cmd)
	cmd.WaitDelay = 100 * time.Millisecond
	var overflow atomic.Bool
	stdout := &cappedBuffer{max: limit(req.MaxStdout, 1<<20), overflow: &overflow, cancel: cancel}
	stderr := &cappedBuffer{max: limit(req.MaxStderr, 16<<10), overflow: &overflow, cancel: cancel}
	cmd.Stdout, cmd.Stderr = stdout, stderr
	err = cmd.Run()
	out := Output{
		Stdout: stdout.data.Bytes(), Stderr: redact.Redact(strings.TrimSpace(stderr.data.String())).Text,
		Truncated: overflow.Load(), TimedOut: errors.Is(ctx.Err(), context.DeadlineExceeded),
	}
	if cmd.ProcessState != nil {
		out.ExitCode = cmd.ProcessState.ExitCode()
	}
	switch {
	case out.Truncated:
		out.Reason = "output-limit"
	case out.TimedOut:
		out.Reason = "timeout"
	case strings.Contains(out.Stderr, "dubious ownership"):
		out.Reason = "safe-directory"
	case err != nil:
		out.Reason = "command-failed"
	default:
		return out, nil
	}
	return out, fmt.Errorf("%s: %s", bin, out.Reason)
}
