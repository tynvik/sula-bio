package mcp

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/tynvik/sula-bio/internal/bio"
	"github.com/tynvik/sula-bio/internal/route"
	"github.com/tynvik/sula-bio/internal/store"
)

// DefaultRootsTimeout bounds how long the MCP server waits for a client's
// roots/list response before falling back to the process working directory.
const DefaultRootsTimeout = 2 * time.Second

type mcpRoot struct {
	URI  string `json:"uri"`
	Name string `json:"name,omitempty"`
}

// RootCandidate describes one workspace root discovered via MCP roots/list
// that resolves to a valid Sula Bio ledger (SPEC-1.0 §9.2).
type RootCandidate struct {
	Index      int    `json:"-"`
	Handle     string `json:"handle"`
	EntityID   string `json:"entity_id"`
	Name       string `json:"name"`
	RootURI    string `json:"root_uri"`
	RootDir    string `json:"-"`
	LedgerPath string `json:"-"`
	Tenant     string `json:"tenant,omitempty"`
}

type rootsAnalysis struct {
	Candidates      []RootCandidate
	DistinctLedgers int
	FirstValidDir   string
	SingleLedgerDir string
	TotalRoots      int
}

// parseFileURI parses an RFC 8089 file:// URI (including Windows file:///C:/...
// and UNC file://server/share/... as well as UTF-8 percent-encoded POSIX paths)
// and returns the cleaned existing directory path.
func parseFileURI(raw string) (string, bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", false
	}
	p, err := store.FileURIToPath(raw)
	if err != nil || p == "" {
		return "", false
	}
	cleaned := filepath.Clean(p)
	if !filepath.IsAbs(cleaned) {
		return "", false
	}
	st, err := os.Stat(cleaned)
	if err != nil || !st.IsDir() {
		return "", false
	}
	return cleaned, true
}

// parseWorkspaceParam parses a per-call `cwd` or `workspace` argument accepting
// either an RFC 8089 file:// URI or a local filesystem path.
func parseWorkspaceParam(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", nil
	}
	if strings.HasPrefix(strings.ToLower(trimmed), "file://") {
		p, err := store.FileURIToPath(trimmed)
		if err != nil {
			return "", domainError(bio.ErrInvalidURI, "invalid workspace file:// URI: "+err.Error())
		}
		trimmed = p
	}
	abs, err := filepath.Abs(trimmed)
	if err != nil {
		return "", domainError(bio.ErrInvalidRequest, "invalid workspace path: "+err.Error())
	}
	cleaned := filepath.Clean(abs)
	st, err := os.Stat(cleaned)
	if err != nil || !st.IsDir() {
		return "", domainError(bio.ErrEntityNotFound, "workspace directory does not exist: "+cleaned)
	}
	return cleaned, nil
}

// analyzeRoots inspects every MCP client root in roots/list order (1-based index),
// registering every root resolving a ledger as @root:<n> and counting distinct ledgers.
// Sibling git worktrees sharing the same entity_id and git-common-dir count as one
// logical entity; distinct entity_ids (or non-sibling replicas) count as distinct ledgers.
func analyzeRoots(roots []mcpRoot, userHome string) rootsAnalysis {
	var res rootsAnalysis
	res.TotalRoots = len(roots)
	distinctKeys := make(map[string]bool)
	var seenLedgerPaths []string

	for i, r := range roots {
		dir, ok := parseFileURI(r.URI)
		if !ok {
			continue
		}
		if res.FirstValidDir == "" {
			res.FirstValidDir = dir
		}
		ledgerPath, cfg, found := route.ResolveWorkspaceLedger(dir, userHome)
		if !found {
			continue
		}
		name := cfg.DisplayName
		if name == "" {
			name = r.Name
		}
		cand := RootCandidate{
			Index:      i + 1,
			Handle:     fmt.Sprintf("@root:%d", i+1),
			EntityID:   cfg.EntityID,
			Name:       name,
			RootURI:    r.URI,
			RootDir:    dir,
			LedgerPath: ledgerPath,
			Tenant:     cfg.Tenant,
		}
		res.Candidates = append(res.Candidates, cand)

		// Determine if this ledger is distinct from previously seen ledgers.
		isSiblingOfExisting := false
		for _, prevLP := range seenLedgerPaths {
			if store.SamePath(prevLP, ledgerPath) || store.SameGitCommonDir(prevLP, ledgerPath) {
				isSiblingOfExisting = true
				break
			}
		}
		if !isSiblingOfExisting {
			key := cfg.EntityID + "\x00" + store.CanonicalPath(ledgerPath)
			distinctKeys[key] = true
			seenLedgerPaths = append(seenLedgerPaths, ledgerPath)
			if res.SingleLedgerDir == "" {
				res.SingleLedgerDir = dir
			}
		}
	}
	res.DistinctLedgers = len(distinctKeys)
	if res.DistinctLedgers != 1 {
		res.SingleLedgerDir = ""
	}
	return res
}

// selectWorkspaceFromRoots picks the best local workspace directory when at most
// one distinct ledger is present across client roots. Returns "" when >= 2 distinct
// ledgers exist so callers NEVER silently bind @here to roots[0].
func selectWorkspaceFromRoots(roots []mcpRoot, userHome string) string {
	a := analyzeRoots(roots, userHome)
	if a.DistinctLedgers >= 2 {
		return ""
	}
	if a.SingleLedgerDir != "" {
		return a.SingleLedgerDir
	}
	return a.FirstValidDir
}
