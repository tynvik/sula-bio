package capture

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/tynvik/sula-bio/internal/bio"
	"github.com/tynvik/sula-bio/internal/store"
)

const (
	autoDiscoverMaxBudget    = 400 * time.Millisecond
	autoDiscoverMaxDepth     = 5
	autoDiscoverActiveWindow = 30 * 24 * time.Hour
	autoDiscoverSampleBytes  = 16 << 10
	autoDiscoverSampleLines  = 8
)

var autoDiscoverSkipDirs = map[string]bool{
	".git":          true,
	"node_modules":  true,
	"caches":        true,
	".trash":        true,
	"trash":         true,
	"go":            true,
	"cargo":         true,
	".cargo":        true,
	".rustup":       true,
	".npm":          true,
	".pnpm-store":   true,
	".yarn":         true,
	".venv":         true,
	"venv":          true,
	"__pycache__":   true,
	"site-packages": true,
	".ssh":          true,
	".aws":          true,
	".gnupg":        true,
	".kube":         true,
	".docker":       true,
	"keychains":     true,
	"sula-bio":      true,
	".sula-bio":     true,
	"spool":         true,
}

var reUUIDLike = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
var reDateSeg = regexp.MustCompile(`^\d{4}(-\d{2}(-\d{2})?)?$`)
var reDigitSeg = regexp.MustCompile(`^\d{2,4}$`)

// AutoDiscoverOptions configures bounded structural discovery of unmanaged
// local agent transcript streams.
type AutoDiscoverOptions struct {
	UserHome      string
	HostConfigDir string
	ExtraTrust    []string
	Now           func() time.Time
	MaxBudget     time.Duration
}

// DiscoveredSource describes one unmanaged active conversation stream inferred
// purely from structural JSONL sniffing (zero hardcoded vendor names).
type DiscoveredSource struct {
	Slug           string   `json:"slug"`
	Pattern        string   `json:"pattern"`
	StructureType  string   `json:"structure_type"`
	ActiveFiles    int      `json:"active_files"`
	LatestMtime    string   `json:"latest_mtime"`
	SampleFiles    []string `json:"sample_files,omitempty"`
	PreferSiblings bool     `json:"prefer_siblings,omitempty"`
}

// AutoDiscoverReport summarizes one `harvest --discover` scan.
type AutoDiscoverReport struct {
	Sources      []DiscoveredSource `json:"sources"`
	FilesSampled int                `json:"files_sampled"`
	BudgetHit    bool               `json:"budget_hit,omitempty"`
	DurationMs   int64              `json:"duration_ms"`
}

// AdoptReport summarizes one `harvest --adopt` run.
type AdoptReport struct {
	Discover       AutoDiscoverReport `json:"discover"`
	Adopted        []string           `json:"adopted,omitempty"`
	AdapterFiles   []string           `json:"adapter_files,omitempty"`
	TrustFile      string             `json:"trust_file,omitempty"`
	Harvest        *HarvestReport     `json:"harvest,omitempty"`
}

// DiscoverUnmanagedConversationSources scans common local agent state roots under
// userHome within a strict 400ms / depth<=5 / zero-symlink budget to locate active
// (<=30d) structured conversation JSONL streams not covered by any enabled adapter.
func DiscoverUnmanagedConversationSources(opts AutoDiscoverOptions) AutoDiscoverReport {
	start := time.Now()
	now := start.UTC()
	if opts.Now != nil {
		now = opts.Now().UTC()
	}
	budget := opts.MaxBudget
	if budget <= 0 {
		budget = autoDiscoverMaxBudget
	}
	deadline := start.Add(budget)

	userHome := strings.TrimSpace(opts.UserHome)
	if userHome == "" {
		if uh, err := os.UserHomeDir(); err == nil {
			userHome = uh
		}
	}
	if userHome == "" {
		return AutoDiscoverReport{}
	}
	userHome = filepath.Clean(userHome)
	cfgDir := strings.TrimSpace(opts.HostConfigDir)
	if cfgDir == "" {
		cfgDir = store.DefaultConfigDir(userHome)
	}

	// Build exact set of files already covered by enabled adapters.
	covered := make(map[string]bool)
	loaded, _ := LoadAdapters(cfgDir, opts.ExtraTrust...)
	for _, desc := range loaded.Descriptors {
		if desc.Disabled || len(desc.Paths) == 0 {
			continue
		}
		for _, fp := range DiscoverAdapterFiles(desc, userHome) {
			covered[filepath.Clean(fp)] = true
			// Also mark transcript.jsonl as covered if its sibling transcript_full.jsonl is covered.
			if filepath.Base(fp) == "transcript_full.jsonl" {
				covered[filepath.Join(filepath.Dir(fp), "transcript.jsonl")] = true
			}
		}
	}

	// Enumerate bounded local agent state roots under userHome.
	scanRoots := collectAutoDiscoverRoots(userHome)
	cutoff := now.Add(-autoDiscoverActiveWindow)

	type groupAccum struct {
		pattern   string
		structTyp string
		files     []string
		latest    time.Time
		hasFull   bool
	}
	groups := make(map[string]*groupAccum)
	rep := AutoDiscoverReport{}

	var walk func(dir string, depth int)
	walk = func(dir string, depth int) {
		if depth > autoDiscoverMaxDepth {
			return
		}
		if time.Now().After(deadline) {
			rep.BudgetHit = true
			return
		}
		entries, err := os.ReadDir(dir)
		if err != nil {
			return
		}
		for _, e := range entries {
			if time.Now().After(deadline) {
				rep.BudgetHit = true
				return
			}
			name := e.Name()
			if e.Type()&os.ModeSymlink != 0 {
				continue
			}
			full := filepath.Join(dir, name)
			if e.IsDir() {
				low := strings.ToLower(name)
				if autoDiscoverSkipDirs[low] {
					continue
				}
				// Skip Library/Caches explicitly.
				if strings.HasSuffix(filepath.ToSlash(full), "/Library/Caches") {
					continue
				}
				walk(full, depth+1)
				continue
			}
			if !strings.HasSuffix(strings.ToLower(name), ".jsonl") {
				continue
			}
			clean := filepath.Clean(full)
			if covered[clean] {
				continue
			}
			info, iErr := e.Info()
			if iErr != nil || !info.Mode().IsRegular() || info.Size() == 0 {
				continue
			}
			mtime := info.ModTime().UTC()
			if mtime.Before(cutoff) {
				continue
			}
			rep.FilesSampled++
			sType, ok := sniffConversationJSONL(clean)
			if !ok {
				continue
			}
			pat := inferAdapterGlobPattern(clean, userHome)
			if pat == "" {
				continue
			}
			g := groups[pat]
			if g == nil {
				g = &groupAccum{pattern: pat, structTyp: sType}
				groups[pat] = g
			}
			g.files = append(g.files, clean)
			if mtime.After(g.latest) {
				g.latest = mtime
			}
			if filepath.Base(clean) == "transcript_full.jsonl" {
				g.hasFull = true
			}
		}
	}

	for _, root := range scanRoots {
		if time.Now().After(deadline) {
			rep.BudgetHit = true
			break
		}
		st, err := os.Lstat(root)
		if err != nil || !st.IsDir() || st.Mode()&os.ModeSymlink != 0 {
			continue
		}
		walk(root, 0)
	}

	for _, g := range groups {
		slices.Sort(g.files)
		samples := g.files
		if len(samples) > 3 {
			samples = samples[:3]
		}
		rep.Sources = append(rep.Sources, DiscoveredSource{
			Slug:           deriveAutoSourceSlug(g.pattern),
			Pattern:        g.pattern,
			StructureType:  g.structTyp,
			ActiveFiles:    len(g.files),
			LatestMtime:    g.latest.Format(time.RFC3339),
			SampleFiles:    samples,
			PreferSiblings: g.hasFull,
		})
	}
	slices.SortFunc(rep.Sources, func(a, b DiscoveredSource) int {
		if a.ActiveFiles != b.ActiveFiles {
			return b.ActiveFiles - a.ActiveFiles
		}
		return strings.Compare(a.Pattern, b.Pattern)
	})
	rep.DurationMs = time.Since(start).Milliseconds()
	return rep
}

func collectAutoDiscoverRoots(userHome string) []string {
	seen := make(map[string]bool)
	var roots []string
	add := func(p string) {
		p = filepath.Clean(p)
		if seen[p] {
			return
		}
		st, err := os.Lstat(p)
		if err != nil || !st.IsDir() || st.Mode()&os.ModeSymlink != 0 {
			return
		}
		seen[p] = true
		roots = append(roots, p)
	}

	// Scan dot-directories directly under $HOME matching common agent CLI conventions,
	// excluding sensitive / heavy directories.
	if topEntries, err := os.ReadDir(userHome); err == nil {
		for _, e := range topEntries {
			if !e.IsDir() || e.Type()&os.ModeSymlink != 0 {
				continue
			}
			name := e.Name()
			if !strings.HasPrefix(name, ".") {
				continue
			}
			low := strings.ToLower(name)
			if autoDiscoverSkipDirs[low] {
				continue
			}
			if low == ".config" {
				// Scan one level down inside ~/.config/* (excluding sula-bio).
				cfgDir := filepath.Join(userHome, name)
				if subs, sErr := os.ReadDir(cfgDir); sErr == nil {
					for _, sub := range subs {
						if sub.IsDir() && sub.Type()&os.ModeSymlink == 0 && !autoDiscoverSkipDirs[strings.ToLower(sub.Name())] {
							add(filepath.Join(cfgDir, sub.Name()))
						}
					}
				}
				continue
			}
			if low == ".gemini" || strings.HasPrefix(low, ".claude") || strings.HasPrefix(low, ".codex") ||
				strings.HasPrefix(low, ".cursor") || strings.HasPrefix(low, ".windsurf") ||
				strings.HasPrefix(low, ".continue") || strings.HasPrefix(low, ".aider") ||
				strings.Contains(low, "agent") || strings.Contains(low, "cli") ||
				strings.Contains(low, "chat") || strings.Contains(low, "llm") ||
				strings.Contains(low, "ai") || strings.Contains(low, "code") ||
				strings.Contains(low, "hermes") || strings.Contains(low, "opencode") ||
				strings.Contains(low, "roo") || strings.Contains(low, "cline") {
				add(filepath.Join(userHome, name))
			}
		}
	}

	// macOS ~/Library/Application Support/* (bounded by autoDiscoverMaxBudget & skip list).
	if runtime.GOOS == "darwin" {
		appSup := filepath.Join(userHome, "Library", "Application Support")
		if subs, err := os.ReadDir(appSup); err == nil {
			for _, sub := range subs {
				if !sub.IsDir() || sub.Type()&os.ModeSymlink != 0 {
					continue
				}
				low := strings.ToLower(sub.Name())
				if autoDiscoverSkipDirs[low] {
					continue
				}
				if strings.Contains(low, "claude") || strings.Contains(low, "codex") ||
					strings.Contains(low, "cursor") || strings.Contains(low, "windsurf") ||
					strings.Contains(low, "antigravity") || strings.Contains(low, "agent") ||
					strings.Contains(low, "code") || strings.Contains(low, "zed") ||
					strings.Contains(low, "continue") || strings.Contains(low, "chat") {
					add(filepath.Join(appSup, sub.Name()))
				}
			}
		}
	}

	// Windows %APPDATA%/*
	if runtime.GOOS == "windows" {
		if appData := strings.TrimSpace(os.Getenv("APPDATA")); appData != "" {
			if subs, err := os.ReadDir(appData); err == nil {
				for _, sub := range subs {
					if sub.IsDir() && sub.Type()&os.ModeSymlink == 0 && !autoDiscoverSkipDirs[strings.ToLower(sub.Name())] {
						add(filepath.Join(appData, sub.Name()))
					}
				}
			}
		}
	}
	slices.Sort(roots)
	return roots
}

// sniffConversationJSONL inspects the first <=16 KiB (<=8 lines) of a .jsonl file
// and returns (structureType, true) if at least 1 line is a valid structured
// user/assistant dialogue turn.
func sniffConversationJSONL(filePath string) (string, bool) {
	f, err := os.Open(filePath)
	if err != nil {
		return "", false
	}
	defer f.Close()
	br := bufio.NewReaderSize(io.LimitReader(f, autoDiscoverSampleBytes), 8192)
	uDesc := UniversalJSONLDescriptor("probe")
	now := time.Now().UTC()
	for lineNo := 0; lineNo < autoDiscoverSampleLines; lineNo++ {
		line, rErr := br.ReadBytes('\n')
		trimmed := bytes.TrimSpace(line)
		if len(trimmed) > 0 && trimmed[0] == '{' {
			var doc map[string]any
			if json.Unmarshal(trimmed, &doc) == nil {
				// Reject Sula Bio's own spool / witness / session-turn files.
				if fmtStr, _ := doc["format"].(string); strings.HasPrefix(fmtStr, "sula-bio/") {
					return "", false
				}
				ctx := ExtractContext{}
				if turn, ok := buildTurnFromObject(uDesc, doc, filePath, &ctx, lineNo+1, now); ok {
					if (turn.Role == "user" || turn.Role == "assistant") && len(turn.ContentParts) > 0 {
						if typ, _ := doc["type"].(string); typ == "USER_INPUT" || typ == "PLANNER_RESPONSE" {
							return "step-based-jsonl", true
						}
						if _, hasMsg := doc["message"]; hasMsg {
							return "message-envelope-jsonl", true
						}
						return "role-content-jsonl", true
					}
				}
			}
		}
		if rErr != nil {
			break
		}
	}
	return "", false
}

func inferAdapterGlobPattern(filePath, userHome string) string {
	rel, err := filepath.Rel(userHome, filePath)
	if err != nil || strings.HasPrefix(rel, "..") {
		return ""
	}
	segs := strings.Split(filepath.ToSlash(rel), "/")
	if len(segs) < 2 {
		return ""
	}
	base := segs[len(segs)-1]
	// Preserve recognizable brain/{conversation_id}/.system_generated/logs/transcript[_full].jsonl layout.
	if len(segs) >= 5 && segs[len(segs)-2] == "logs" && segs[len(segs)-3] == ".system_generated" && segs[len(segs)-5] == "brain" {
		prefix := strings.Join(segs[:len(segs)-4], "/")
		return "~/" + prefix + "/{conversation_id}/.system_generated/logs/" + base
	}
	// Generalize trailing date / UUID / conversation segments into clean glob patterns.
	out := make([]string, 0, len(segs))
	out = append(out, "~")
	for i := 0; i < len(segs)-1; i++ {
		s := segs[i]
		if reUUIDLike.MatchString(s) {
			out = append(out, "{conversation_id}")
		} else if reDateSeg.MatchString(s) || reDigitSeg.MatchString(s) {
			if out[len(out)-1] != "**" {
				out = append(out, "**")
			}
		} else {
			out = append(out, s)
		}
	}
	if base == "transcript_full.jsonl" || base == "transcript.jsonl" {
		out = append(out, base)
	} else {
		if out[len(out)-1] != "**" {
			out = append(out, "**")
		}
		out = append(out, "*.jsonl")
	}
	return strings.Join(out, "/")
}

func deriveAutoSourceSlug(pattern string) string {
	trimmed := strings.TrimPrefix(pattern, "~/")
	segs := strings.Split(trimmed, "/")
	var parts []string
	for _, s := range segs {
		if s == "" || s == "*" || s == "**" || strings.HasPrefix(s, "{") || strings.HasSuffix(s, ".jsonl") {
			continue
		}
		cleaned := strings.TrimLeft(strings.ToLower(s), ".")
		var b strings.Builder
		for i := 0; i < len(cleaned); i++ {
			c := cleaned[i]
			if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_' {
				b.WriteByte(c)
			} else {
				b.WriteByte('-')
			}
		}
		p := strings.Trim(b.String(), "-_")
		if p != "" && p != "config" && p != "library" && p != "application-support" {
			parts = append(parts, p)
			if len(parts) == 2 {
				break
			}
		}
	}
	slug := strings.Join(parts, "-")
	if slug == "" {
		slug = "discovered"
	}
	if len(slug) > 48 {
		slug = strings.TrimRight(slug[:48], "-_")
	}
	return slug
}

// AdoptDiscoveredSources generates declarative sula-bio/adapter@1 descriptors in
// $SULA_BIO_CONFIG/adapters/auto-<slug>.json, authorizes their SHA-256 digests in
// local trust.json (explicit user CLI action, SPEC-1.0 §8.4), and immediately runs
// an incremental Harvest pass.
func AdoptDiscoveredSources(ctx context.Context, svc *bio.Service, opts HarvestOptions) (AdoptReport, error) {
	nowFn := opts.Now
	if nowFn == nil {
		nowFn = func() time.Time { return time.Now().UTC() }
	}
	userHome := opts.UserHome
	if userHome == "" {
		if uh, err := os.UserHomeDir(); err == nil {
			userHome = uh
		}
	}
	cfgDir := opts.HostConfigDir
	if cfgDir == "" {
		cfgDir = store.DefaultConfigDir(userHome)
	}
	disc := DiscoverUnmanagedConversationSources(AutoDiscoverOptions{
		UserHome:      userHome,
		HostConfigDir: cfgDir,
		ExtraTrust:    opts.ExtraTrust,
		Now:           nowFn,
	})
	rep := AdoptReport{Discover: disc}
	if len(disc.Sources) == 0 {
		return rep, nil
	}
	adaptersDir := filepath.Join(cfgDir, "adapters")
	trustPath := filepath.Join(cfgDir, "trust.json")
	rep.TrustFile = trustPath

	if !opts.DryRun {
		if err := os.MkdirAll(adaptersDir, 0o700); err != nil {
			return rep, err
		}
	}

	nowTime := nowFn().UTC()
	usedSlugs := make(map[string]int)
	for _, src := range disc.Sources {
		slug := src.Slug
		usedSlugs[slug]++
		if usedSlugs[slug] > 1 {
			slug = fmt.Sprintf("%s-%d", slug, usedSlugs[slug])
		}
		name := "auto-" + slug
		if len(name) > 63 {
			name = strings.TrimRight(name[:63], "-_")
		}
		desc := UniversalJSONLDescriptor(slug)
		desc.Name = name
		desc.Client = slug
		desc.Description = fmt.Sprintf("Auto-adopted %s transcript source (%s).", src.StructureType, src.Pattern)
		desc.Paths = []string{src.Pattern}
		if src.PreferSiblings {
			desc.PreferSiblings = map[string]string{"transcript.jsonl": "transcript_full.jsonl"}
		}

		raw, mErr := json.MarshalIndent(desc, "", "  ")
		if mErr != nil {
			return rep, mErr
		}
		raw = append(raw, '\n')
		dest := filepath.Join(adaptersDir, name+".json")

		if !opts.DryRun {
			if err := store.WriteFileAtomic(dest, raw, 0o600); err != nil {
				return rep, err
			}
			if _, err := ApproveTrustItem(trustPath, "adapter", name, raw, nowTime); err != nil {
				return rep, err
			}
		}
		rep.Adopted = append(rep.Adopted, name)
		rep.AdapterFiles = append(rep.AdapterFiles, dest)
	}

	if !opts.DryRun && len(rep.Adopted) > 0 {
		hOpts := opts
		hOpts.UserHome = userHome
		hOpts.HostConfigDir = cfgDir
		hRep, hErr := Harvest(ctx, svc, hOpts)
		if hErr != nil {
			return rep, hErr
		}
		rep.Harvest = &hRep
	}
	return rep, nil
}
