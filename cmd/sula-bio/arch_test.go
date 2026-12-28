package main

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"testing"
)

func TestArchitecture(t *testing.T) {
	_, testPath, _, _ := runtime.Caller(0)
	// WalkDir does not follow a symlinked root, so resolve it first.
	root, err := filepath.EvalSymlinks(filepath.Join(filepath.Dir(testPath), "..", ".."))
	if err != nil {
		t.Fatal(err)
	}

	// 1. Enforce zero external dependencies in go.mod (pure Go stdlib).
	mod, err := os.ReadFile(filepath.Join(root, "go.mod"))
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range strings.Split(string(mod), "\n") {
		fields := strings.Fields(line)
		if len(fields) > 0 && (fields[0] == "require" || fields[0] == "replace" || fields[0] == "exclude") {
			t.Errorf("go.mod contains a dependency directive: %s", fields[0])
		}
	}

	// 2. Enforce public tree subtraction (site/ and legacy docs/ must be absent).
	for _, removedDir := range []string{"site", "docs"} {
		if _, err := os.Stat(filepath.Join(root, removedDir)); !os.IsNotExist(err) {
			t.Errorf("public tree must not contain removed directory %q", removedDir)
		}
	}

	// 3. Verify independent PEP-8 O(n) Python Reader-L1 verifier stays <= 650 lines.
	sbverifyRaw, err := os.ReadFile(filepath.Join(root, "verifiers", "python", "sbverify.py"))
	if err != nil {
		t.Errorf("missing verifiers/python/sbverify.py: %v", err)
	} else {
		lines := strings.Count(string(sbverifyRaw), "\n")
		if lines > 650 {
			t.Errorf("verifiers/python/sbverify.py has %d lines (must be <= 650)", lines)
		}
	}

	// 4. Verify Go imports across the entire tree (pure stdlib, no CGO, os/exec only in internal/safeexec).
	std := filepath.Join(runtime.GOROOT(), "src")
	err = filepath.WalkDir(root, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() && path != root && (strings.HasPrefix(d.Name(), ".") || d.Name() == "dist" || d.Name() == "bin") {
			return filepath.SkipDir
		}
		if d.IsDir() || !strings.HasSuffix(path, ".go") {
			return nil
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		relSlash := filepath.ToSlash(rel)
		source, err := parser.ParseFile(token.NewFileSet(), path, nil, parser.ImportsOnly)
		if err != nil {
			return err
		}
		for _, spec := range source.Imports {
			name, err := strconv.Unquote(spec.Path.Value)
			if err != nil {
				return err
			}
			switch {
			case name == "os/exec" && !strings.HasPrefix(relSlash, "internal/safeexec/"):
				t.Errorf("%s: route process execution through internal/safeexec", relSlash)
			case strings.Contains(name, "tools/sula"+"_vector") || strings.Contains(name, "/frag"+"ments"):
				t.Errorf("%s: development memory is not a Go dependency", relSlash)
			case strings.Contains(name, "internal/"+"men"+"ext") || strings.Contains(name, "internal/"+"vec"+"tor"):
				t.Errorf("%s: legacy personal importer package %q is forbidden", relSlash, name)
			case strings.HasPrefix(name, "github.com/tynvik/sula-bio/"):
			case name == "C":
				t.Errorf("%s: CGO is unsupported", relSlash)
			default:
				if st, err := os.Stat(filepath.Join(std, name)); err != nil || !st.IsDir() {
					t.Errorf("%s: non-standard import %q", relSlash, name)
				}
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}

	// 5. Public release leak & hygiene gate across ALL tracked/public files outside .sula-bio/.
	// Banned terms are constructed via concatenation so source scans stay at 0 hits.
	bannedCaseInsensitive := []string{
		"men" + "ext",
		"me" + "-next",
		"sula" + "_vector",
		"isOr" + "caDispatch",
		"/var/lib/" + "sula-bio",
		"+08" + ":00",
		"/Users/" + "j",
		"j" + "mac",
		"gffi" + "nano",
		"x2" + "30",
		"seoul" + "-ts",
		"ali" + "-ts",
		"vps" + "-sea",
		"gz" + "-ts",
		"irihi" + "yahnj/sula" + "-bio",
	}
	// Predecessor archive attribution is permitted strictly in these four
	// top-level lineage documents; banned everywhere else.
	lineagePredecessorDocs := map[string]bool{
		"README.md":       true,
		"README.zh-CN.md": true,
		"NOTICE":          true,
		"CHANGELOG.md":    true,
	}
	predecessorRepo := "sula" + "-vector"
	predecessorOwner := "irihi" + "yahnj"
	predecessorFull := predecessorOwner + "/" + predecessorRepo
	bannedWordRegexes := []*regexp.Regexp{
		regexp.MustCompile(`(?i)\b` + "or" + "ca" + `\b`),
	}
	bannedCaseSensitive := []string{
		"sula" + "bio",
	}

	scanFile := func(fullPath, relSlash string) {
		raw, readErr := os.ReadFile(fullPath)
		if readErr != nil {
			t.Errorf("read %s: %v", relSlash, readErr)
			return
		}
		rawStr := string(raw)
		low := strings.ToLower(rawStr)
		for _, term := range bannedCaseInsensitive {
			if strings.Contains(low, strings.ToLower(term)) {
				t.Errorf("%s: contains banned legacy/private token %q", relSlash, term)
			}
		}
		if lineagePredecessorDocs[relSlash] {
			scrubbed := strings.ReplaceAll(low, predecessorFull, "")
			if strings.Contains(scrubbed, predecessorOwner) {
				t.Errorf("%s: contains disallowed bare/non-predecessor token %q", relSlash, predecessorOwner)
			}
		} else {
			for _, term := range []string{predecessorRepo, predecessorOwner} {
				if strings.Contains(low, term) {
					t.Errorf("%s: contains banned legacy/private token %q", relSlash, term)
				}
			}
		}
		for _, re := range bannedWordRegexes {
			if re.MatchString(rawStr) {
				t.Errorf("%s: contains banned internal tool token matching %s", relSlash, re.String())
			}
		}
		for _, term := range bannedCaseSensitive {
			if strings.Contains(rawStr, term) {
				t.Errorf("%s: contains banned lowercase token %q", relSlash, term)
			}
		}
	}

	// Required top-level public directories and release files must exist.
	for _, dir := range []string{"cmd", "internal", "adapters", "scripts", "verifiers", ".github", "spec"} {
		if _, err := os.Stat(filepath.Join(root, dir)); os.IsNotExist(err) {
			t.Errorf("expected public directory %q to exist", dir)
		}
	}
	for _, rel := range []string{
		"spec/SPEC-1.0.md",
		"Makefile",
		"README.md",
		"README.zh-CN.md",
		"SECURITY.md",
		"CONTRIBUTING.md",
		"GOVERNANCE.md",
		"LICENSE",
		"LICENSE-SPEC",
		"NOTICE",
	} {
		if _, err := os.Stat(filepath.Join(root, filepath.FromSlash(rel))); err != nil {
			t.Errorf("required public release file %q missing: %v", rel, err)
		}
	}

	// Walk every file outside .git/, .sula-bio/, dist/, bin/, and testdata/.
	err = filepath.WalkDir(root, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() {
			name := d.Name()
			if path != root && (name == ".git" || name == ".sula-bio" || name == "dist" || name == "bin" || name == "testdata") {
				return filepath.SkipDir
			}
			return nil
		}
		if d.Name() == ".git" || d.Name() == ".DS_Store" || d.Name() == ".sula-bio-link" {
			return nil
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		scanFile(path, filepath.ToSlash(rel))
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

// TestArchConceptGraphIsolatedFromFold enforces SB-3 static isolation:
// slot-folding roots in internal/bio MUST NEVER reach ConceptGraph,
// BuildConceptGraph, or ExtractTrustedConceptAliases (directly or transitively).
func TestArchConceptGraphIsolatedFromFold(t *testing.T) {
	_, testPath, _, _ := runtime.Caller(0)
	dir := filepath.Join(filepath.Dir(testPath), "..", "..", "internal", "bio")
	files, err := filepath.Glob(filepath.Join(dir, "*.go"))
	if err != nil || len(files) == 0 {
		t.Fatalf("glob %s: %v (%d files)", dir, err, len(files))
	}
	banned := map[string]bool{
		"ConceptGraph":                 true,
		"BuildConceptGraph":            true,
		"BuildConceptGraphScoped":      true,
		"BuildConceptGraphFromEntries": true,
		"ExtractTrustedConceptAliases": true,
	}
	refs := map[string]map[string]bool{}
	fset := token.NewFileSet()
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") || strings.HasSuffix(f, "_folddiff.go") {
			continue
		}
		af, err := parser.ParseFile(fset, f, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, d := range af.Decls {
			fd, ok := d.(*ast.FuncDecl)
			if !ok || fd.Body == nil {
				continue
			}
			set := refs[fd.Name.Name]
			if set == nil {
				set = map[string]bool{}
				refs[fd.Name.Name] = set
			}
			ast.Inspect(fd, func(n ast.Node) bool {
				if id, ok := n.(*ast.Ident); ok {
					set[id.Name] = true
				}
				return true
			})
		}
	}
	roots := []string{
		"FoldEntriesV4",
		"BuildKeyDSU",
		"buildSlotIndexSem",
		"CompleteSlotKeyOnWrite",
		"CollectEntityDueReviews",
		"LoadOrBuildQuantizeCaches",
		"BuildWorldBase",
	}
	seen := map[string]bool{}
	var walk func(name, path string)
	walk = func(name, path string) {
		if banned[name] {
			t.Errorf("fold path reaches %s via %s", name, path)
			return
		}
		if seen[name] {
			return
		}
		seen[name] = true
		for ref := range refs[name] {
			if banned[ref] || refs[ref] != nil {
				walk(ref, path+" -> "+ref)
			}
		}
	}
	for _, r := range roots {
		if refs[r] == nil {
			t.Fatalf("fold root %s not found; update the gate", r)
		}
		walk(r, r)
	}
}

// TestArchNoFilterBeforeFold enforces the R3 fold-before-filter invariant:
// FilterEntriesForPeerScope MUST NEVER feed into FoldEntriesV4 anywhere in internal/bio.
func TestArchNoFilterBeforeFold(t *testing.T) {
	_, testPath, _, _ := runtime.Caller(0)
	dir := filepath.Join(filepath.Dir(testPath), "..", "..", "internal", "bio")
	files, err := filepath.Glob(filepath.Join(dir, "*.go"))
	if err != nil || len(files) == 0 {
		t.Fatalf("glob %s: %v", dir, err)
	}
	fset := token.NewFileSet()
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		af, err := parser.ParseFile(fset, f, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, d := range af.Decls {
			fd, ok := d.(*ast.FuncDecl)
			if !ok || fd.Body == nil || fd.Name.Name == "FilterEntriesForPeerScope" {
				continue
			}
			filteredVars := map[string]bool{}
			ast.Inspect(fd.Body, func(n ast.Node) bool {
				switch node := n.(type) {
				case *ast.AssignStmt:
					for i, rhs := range node.Rhs {
						if call, ok := rhs.(*ast.CallExpr); ok {
							if id, ok := call.Fun.(*ast.Ident); ok && id.Name == "FilterEntriesForPeerScope" {
								if i < len(node.Lhs) {
									if lid, ok := node.Lhs[i].(*ast.Ident); ok {
										filteredVars[lid.Name] = true
									}
								}
							}
						}
					}
				case *ast.CallExpr:
					if id, ok := node.Fun.(*ast.Ident); ok && id.Name == "FoldEntriesV4" {
						for _, arg := range node.Args {
							if aid, ok := arg.(*ast.Ident); ok && filteredVars[aid.Name] {
								t.Errorf("%s (%s): R3 violation — FilterEntriesForPeerScope result %q passed to FoldEntriesV4", filepath.Base(f), fd.Name.Name, aid.Name)
							}
							if acall, ok := arg.(*ast.CallExpr); ok {
								if cid, ok := acall.Fun.(*ast.Ident); ok && cid.Name == "FilterEntriesForPeerScope" {
									t.Errorf("%s (%s): R3 violation — FilterEntriesForPeerScope passed directly to FoldEntriesV4", filepath.Base(f), fd.Name.Name)
								}
							}
						}
					}
				}
				return true
			})
		}
	}
}

// TestArchRecallPlaneIsolatedFromFold (P2.9 / Spec 0.3):
// Verifies via Go AST inspection that global Fold code (FoldEntriesV4, FoldEntriesMeta,
// fold_rev.go, fold_rev1_folddiff.go) references ZERO recall-plane symbols introduced in v1.4
// (SessionCard, BuildCard, MergeCard, RecallIndex, RecallManifest, ReadSessionDelta,
// DeltaOverlay, Compose, ScoreRecallCards, TokenizeRecall, ClassifyTurn, SpanClass,
// Conservation, EstimateTokens, StageTrace, Associate).
func TestArchRecallPlaneIsolatedFromFold(t *testing.T) {
	_, testPath, _, _ := runtime.Caller(0)
	bioDir := filepath.Join(filepath.Dir(testPath), "..", "..", "internal", "bio")

	forbidden := map[string]bool{
		"SessionCard":                       true,
		"BuildCard":                         true,
		"MergeCard":                         true,
		"SpanLoc":                           true,
		"AnchorTF":                          true,
		"ReadVerifiedSpan":                  true,
		"RenderSessionCardLevel":            true,
		"RecallIndex":                       true,
		"RecallManifest":                    true,
		"BuildRecallIndex":                  true,
		"EnsureRecallIndexFresh":            true,
		"LoadRecallIndex":                   true,
		"LoadRecallIndexWithPolicy":         true,
		"LoadRecallCardsOnlyWithPolicy":     true,
		"ReadSessionDelta":                  true,
		"DeltaOverlay":                      true,
		"DeltaStats":                        true,
		"LoadEffectiveRecallView":           true,
		"LoadEffectiveRecallViewWithPolicy": true,
		"LoadEffectiveRecallCardsOnly":      true,
		"Compose":                           true,
		"Candidate":                         true,
		"Placement":                         true,
		"ScoreRecallCards":                  true,
		"ValidateAndMergeFacets":            true,
		"TokenizeRecall":                    true,
		"NormalizeRecallText":               true,
		"ComputeRecallShingles":             true,
		"ClassifyTurn":                      true,
		"SpanClass":                         true,
		"SpanOwner":                         true,
		"SpanAssistant":                     true,
		"SpanTool":                          true,
		"SpanPaste":                         true,
		"Conservation":                      true,
		"Disposition":                       true,
		"EstimateTokens":                    true,
		"StageTrace":                        true,
		"RecallStage":                       true,
		"Associate":                         true,
		"AssociateOptions":                  true,
		"Thread":                            true,
		"BuildThreadMap":                    true,
		"BuildThreadMapWithContext":         true,
		"DecideRecallMode":                  true,
		"RunSurveyStratifiedAt":             true,
		"AliasEdge":                         true,
		"RecordAliasEdge":                   true,
		"MatchAliasEdges":                   true,
		"LoadAliasEdges":                    true,
		"LookupAliasEdge":                   true,
		"RecallPostingsReader":              true,
	}

	foldFiles := []string{"fold_rev.go", "fold_rev1_folddiff.go", "entries_status.go"}
	fset := token.NewFileSet()
	checkNode := func(fileLabel string, node ast.Node) {
		ast.Inspect(node, func(n ast.Node) bool {
			if id, ok := n.(*ast.Ident); ok && forbidden[id.Name] {
				pos := fset.Position(id.Pos())
				t.Errorf("recall-plane isolation violation: %s:%d references forbidden symbol %q", fileLabel, pos.Line, id.Name)
			}
			return true
		})
	}

	for _, name := range foldFiles {
		full := filepath.Join(bioDir, name)
		af, err := parser.ParseFile(fset, full, nil, 0)
		if err != nil {
			t.Fatalf("parse %s: %v", name, err)
		}
		checkNode(name, af)
	}

	// Also inspect FoldEntriesV4 directly in entry_v4.go.
	entryV4Path := filepath.Join(bioDir, "entry_v4.go")
	af, err := parser.ParseFile(fset, entryV4Path, nil, 0)
	if err != nil {
		t.Fatalf("parse entry_v4.go: %v", err)
	}
	foundFoldV4 := false
	for _, decl := range af.Decls {
		fd, ok := decl.(*ast.FuncDecl)
		if !ok || fd.Name == nil {
			continue
		}
		if strings.HasPrefix(fd.Name.Name, "FoldEntries") {
			foundFoldV4 = true
			checkNode("entry_v4.go:"+fd.Name.Name, fd)
		}
	}
	if !foundFoldV4 {
		t.Fatalf("expected FoldEntriesV4 declaration in entry_v4.go")
	}
}
