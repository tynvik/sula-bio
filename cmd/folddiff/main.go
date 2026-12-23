//go:build folddiff

package main

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/tynvik/sula-bio/internal/bio"
	"github.com/tynvik/sula-bio/internal/route"
	"github.com/tynvik/sula-bio/internal/store"
)

type foldDiffSummary struct {
	Schema        string                     `json:"schema"`
	FromRev       int                        `json:"from_rev"`
	ToRev         int                        `json:"to_rev"`
	Roots         int                        `json:"roots"`
	Entities      int                        `json:"entities"`
	Ledgers       []bio.FoldDiffLedgerReport `json:"ledgers"`
	Unreadable    []string                   `json:"unreadable,omitempty"`
	TreeUnchanged bool                       `json:"tree_unchanged"`
}

func treeDigest(rootPath string) (string, error) {
	var items []string
	err := filepath.WalkDir(rootPath, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		rel, err := filepath.Rel(rootPath, p)
		if err != nil {
			return err
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		items = append(items, fmt.Sprintf("%s|%v|%d|%d", filepath.ToSlash(rel), d.IsDir(), info.Size(), info.ModTime().UnixNano()))
		return nil
	})
	if err != nil {
		return "", err
	}
	slices.Sort(items)
	h := sha256.New()
	for _, it := range items {
		_, _ = h.Write([]byte(it + "\n"))
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func loadOrMintSalt(saltFile string) ([]byte, error) {
	if strings.TrimSpace(saltFile) != "" {
		raw, err := os.ReadFile(saltFile)
		if err != nil {
			return nil, err
		}
		if len(raw) < 16 {
			return nil, fmt.Errorf("salt file must contain at least 16 bytes")
		}
		return raw, nil
	}
	salt := make([]byte, 32)
	if _, err := rand.Read(salt); err != nil {
		return nil, err
	}
	return salt, nil
}

func main() {
	os.Exit(run(os.Args[1:]))
}

func run(args []string) int {
	fs := flag.NewFlagSet("folddiff", flag.ContinueOnError)
	all := fs.Bool("all", false, "scan all registered roots")
	entity := fs.String("entity", "", "single entity selector or path")
	asJSON := fs.Bool("json", false, "emit JSON report")
	saltFile := fs.String("salt-file", "", "optional salt file for cross-run HMAC stability")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	salt, err := loadOrMintSalt(*saltFile)
	if err != nil {
		fmt.Fprintf(os.Stderr, "folddiff: %v\n", err)
		return 4
	}

	var roots []string
	if *all {
		s, err := route.OpenSession(route.SessionOptions{Profile: route.Full, DeferHydrate: true})
		if err != nil {
			fmt.Fprintf(os.Stderr, "folddiff: open session: %v\n", err)
			return 4
		}
		for _, t := range s.ListEntities() {
			if t.RootPath != "" && !slices.Contains(roots, t.RootPath) {
				roots = append(roots, t.RootPath)
			}
		}
		if peers, _, pErr := s.ResolvePeersGroup(); pErr == nil {
			for _, t := range peers {
				if t.RootPath != "" && !slices.Contains(roots, t.RootPath) {
					roots = append(roots, t.RootPath)
				}
			}
		}
	} else if strings.TrimSpace(*entity) != "" {
		if st, sErr := os.Stat(*entity); sErr == nil && st.IsDir() {
			roots = []string{*entity}
		} else {
			s, err := route.OpenSession(route.SessionOptions{Profile: route.Full, DeferHydrate: true})
			if err != nil {
				fmt.Fprintf(os.Stderr, "folddiff: open session: %v\n", err)
				return 4
			}
			h, b, err := s.BindRead(*entity)
			if err != nil {
				fmt.Fprintf(os.Stderr, "folddiff: resolve %q: %v\n", *entity, err)
				return 4
			}
			_ = h.Close()
			roots = []string{b.RootPath}
		}
	} else {
		fmt.Fprintln(os.Stderr, "Usage: folddiff (--all | --entity <selector|path>) [--json] [--salt-file <path>]")
		return 2
	}

	slices.Sort(roots)
	now := time.Now().UTC()
	out := foldDiffSummary{
		Schema:        "sula-bio/fold-diff@1",
		FromRev:       1,
		ToRev:         bio.FoldRev,
		Roots:         len(roots),
		TreeUnchanged: true,
	}
	entitySet := map[string]bool{}
	hasUnattributed := false
	hasRefinementFail := false

	for _, r := range roots {
		blindedRoot := bio.BlindFoldDiffValue(salt, r)
		beforeDig, bErr := treeDigest(r)
		if bErr != nil {
			out.Unreadable = append(out.Unreadable, blindedRoot)
			continue
		}
		h, err := store.OpenHome(r, false, "")
		if err != nil {
			out.Unreadable = append(out.Unreadable, blindedRoot)
			continue
		}
		cfg, cErr := bio.OpenConfig(h)
		if cErr != nil {
			_ = h.Close()
			out.Unreadable = append(out.Unreadable, blindedRoot)
			continue
		}
		entries, eErr := bio.LoadEntriesCataloged(h, cfg, false)
		_ = h.Close()
		if eErr != nil {
			out.Unreadable = append(out.Unreadable, blindedRoot)
			continue
		}
		afterDig, aErr := treeDigest(r)
		if aErr != nil || afterDig != beforeDig {
			out.TreeUnchanged = false
		}
		rep := bio.CompareFoldRev1To2(r, cfg.EntityID, entries, len(cfg.ActiveControllers()) > 0, now, salt)
		out.Ledgers = append(out.Ledgers, rep)
		entitySet[cfg.EntityID] = true
		if rep.Diff.Unattributed > 0 {
			hasUnattributed = true
		}
		if !rep.KeyedRefinementOK {
			hasRefinementFail = true
		}
	}
	out.Entities = len(entitySet)

	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(out)
	} else {
		fmt.Printf("folddiff %d->%d roots=%d entities=%d unreadable=%d tree_unchanged=%v\n",
			out.FromRev, out.ToRev, out.Roots, out.Entities, len(out.Unreadable), out.TreeUnchanged)
		for _, l := range out.Ledgers {
			fmt.Printf("  %s entries=%d removed(concept=%d,given=%d) refine_ok=%v diff=%+v\n",
				l.Root, l.Entries, l.RemovedEdges.Concept, l.RemovedEdges.Given, l.KeyedRefinementOK, l.Diff)
		}
	}

	if !out.TreeUnchanged {
		return 3
	}
	if len(out.Unreadable) > 0 {
		return 4
	}
	if hasUnattributed || hasRefinementFail {
		return 2
	}
	return 0
}
