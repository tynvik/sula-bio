package safeexec

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// WrappedRequest configures a zero-MITM `sula-bio run [--entity <handle>] -- <cmd> [args...]`
// process launch routed strictly through internal/safeexec (SPEC-1.0 §7.3).
type WrappedRequest struct {
	Command   string
	Args      []string
	WorkDir   string
	EntityID  string // injected into SULA_BIO_ENTITY and OTEL_RESOURCE_ATTRIBUTES
	BaseEnv   []string
	Stdin     io.Reader
	Stdout    io.Writer
	Stderr    io.Writer
}

// MergeOTELResourceAttributes sets or updates key=value pairs in an existing
// comma-separated OTEL_RESOURCE_ATTRIBUTES string without discarding unrelated keys.
func MergeOTELResourceAttributes(existing string, updates map[string]string) string {
	type kv struct{ k, v string }
	var ordered []kv
	index := make(map[string]int)

	for _, part := range strings.Split(existing, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		k, v, ok := strings.Cut(part, "=")
		k = strings.TrimSpace(k)
		if !ok || k == "" {
			continue
		}
		if idx, exists := index[k]; exists {
			ordered[idx].v = strings.TrimSpace(v)
		} else {
			index[k] = len(ordered)
			ordered = append(ordered, kv{k: k, v: strings.TrimSpace(v)})
		}
	}

	// Deterministic order for newly added keys.
	var addKeys []string
	for k, v := range updates {
		if strings.TrimSpace(k) == "" || strings.TrimSpace(v) == "" {
			continue
		}
		if idx, exists := index[k]; exists {
			ordered[idx].v = v
		} else {
			addKeys = append(addKeys, k)
		}
	}
	// Sort newly added keys for deterministic output.
	for i := 0; i < len(addKeys); i++ {
		for j := i + 1; j < len(addKeys); j++ {
			if addKeys[j] < addKeys[i] {
				addKeys[i], addKeys[j] = addKeys[j], addKeys[i]
			}
		}
	}
	for _, k := range addKeys {
		ordered = append(ordered, kv{k: k, v: updates[k]})
	}

	var b strings.Builder
	for i, item := range ordered {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(item.k)
		b.WriteByte('=')
		b.WriteString(item.v)
	}
	return b.String()
}

// BuildWrappedEnv produces the child environment for `sula-bio run -- <cmd>`,
// injecting SULA_BIO_ENTITY, SULA_BIO_CWD, and OTEL_RESOURCE_ATTRIBUTES.
func BuildWrappedEnv(baseEnv []string, entityID, cwd string) []string {
	if baseEnv == nil {
		baseEnv = os.Environ()
	}
	existingOTEL := ""
	out := make([]string, 0, len(baseEnv)+3)
	for _, kv := range baseEnv {
		k, v, ok := strings.Cut(kv, "=")
		if !ok {
			continue
		}
		switch k {
		case "SULA_BIO_ENTITY", "SULA_BIO_CWD":
			continue
		case "OTEL_RESOURCE_ATTRIBUTES":
			existingOTEL = v
			continue
		default:
			out = append(out, kv)
		}
	}
	if entityID != "" {
		out = append(out, "SULA_BIO_ENTITY="+entityID)
	}
	if cwd != "" {
		out = append(out, "SULA_BIO_CWD="+cwd)
	}
	otelUpdates := map[string]string{}
	if entityID != "" {
		otelUpdates["sula_bio.entity"] = entityID
	}
	if len(otelUpdates) > 0 {
		out = append(out, "OTEL_RESOURCE_ATTRIBUTES="+MergeOTELResourceAttributes(existingOTEL, otelUpdates))
	} else if existingOTEL != "" {
		out = append(out, "OTEL_RESOURCE_ATTRIBUTES="+existingOTEL)
	}
	return out
}

// RunWrapped executes a user command in zero-MITM pass-through mode with
// SULA_BIO_ENTITY, SULA_BIO_CWD, and OTEL_RESOURCE_ATTRIBUTES injected.
// Returns the child's exit code (and error only if launch failed).
func RunWrapped(ctx context.Context, req WrappedRequest) (int, error) {
	if strings.TrimSpace(req.Command) == "" || strings.ContainsRune(req.Command, 0) {
		return 2, errors.New("command is required")
	}
	workDir := strings.TrimSpace(req.WorkDir)
	if workDir == "" {
		wd, err := os.Getwd()
		if err != nil {
			return 1, err
		}
		workDir = wd
	}
	absWD, err := filepath.Abs(workDir)
	if err != nil {
		return 1, err
	}
	if err := validateWorkDir(absWD); err != nil {
		return 1, err
	}
	cmdPath, err := exec.LookPath(req.Command)
	if err != nil {
		return 127, fmt.Errorf("command not found: %s: %w", req.Command, err)
	}

	cmd := exec.CommandContext(ctx, cmdPath, req.Args...)
	cmd.Dir = absWD
	cmd.Env = BuildWrappedEnv(req.BaseEnv, req.EntityID, absWD)
	cmd.Stdin = req.Stdin
	cmd.Stdout = req.Stdout
	cmd.Stderr = req.Stderr
	if err := cmd.Run(); err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			return exitErr.ExitCode(), nil
		}
		return 1, err
	}
	return 0, nil
}
