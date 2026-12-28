package doctor

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"

	"github.com/tynvik/sula-bio/internal/bio"
	"github.com/tynvik/sula-bio/internal/store"
)

type privateRootMigrationResult struct {
	ColocatedPath     string
	TargetPath        string
	CopiedFiles       int
	MergedFiles       int
	PreservedDstFiles int
	TrustItemsAdded   int
	IgnoredColocTrust bool
	DroppedCacheFiles int
}

func (r privateRootMigrationResult) Summary() string {
	parts := []string{
		fmt.Sprintf("migrated colocated private/ to git-common-dir (%d copied", r.CopiedFiles),
	}
	if r.MergedFiles > 0 {
		parts[0] += fmt.Sprintf(", %d merged", r.MergedFiles)
	}
	if r.PreservedDstFiles > 0 {
		parts[0] += fmt.Sprintf(", %d existing kept", r.PreservedDstFiles)
	}
	parts[0] += ")"
	if r.TrustItemsAdded > 0 {
		parts = append(parts, fmt.Sprintf("migrated %d host trust approval(s)", r.TrustItemsAdded))
	}
	return strings.Join(parts, "; ")
}

func (r privateRootMigrationResult) Details() []string {
	var details []string
	details = append(details, fmt.Sprintf("migrated %s -> %s", r.ColocatedPath, r.TargetPath))
	if r.TrustItemsAdded > 0 {
		details = append(details, fmt.Sprintf("merged %d host-controlled trust item(s) into %s", r.TrustItemsAdded, filepath.Join(r.TargetPath, "trust.json")))
	}
	if r.IgnoredColocTrust {
		details = append(details, "ignored untrusted colocated private/trust.json (never promoted to git-common-dir trust.json)")
	}
	if r.DroppedCacheFiles > 0 {
		details = append(details, fmt.Sprintf("cleared %d rebuildable local/ cache entry(ies) for clean re-indexing", r.DroppedCacheFiles))
	}
	return details
}

type migratedFileVerify struct {
	rel           string
	expectSHA256  string   // when non-empty, exact byte digest expected in dst
	minSize       int64    // when > 0, dst size must be >= minSize
	requiredLines [][]byte // when non-empty, every line must appear in dst
}

// migrateOrphanedColocatedPrivateRoot losslessly migrates a Mode (ii) colocated
// <ledger_dir>/private directory into Mode (i) <git_common_dir>/sula-bio/e/<eid>
// under the entity write lock, merges host-controlled approvals from
// $SULA_BIO_DATA/trust/<eid>.json (NEVER from <ledger_dir>/private/trust.json),
// verifies every migrated artifact, and removes <ledger_dir>/private only after
// full verification succeeds.
func migrateOrphanedColocatedPrivateRoot(
	ctx context.Context,
	w *store.Home,
	eid string,
	orphan *store.OrphanedColocatedPrivateRoot,
	hostDataDir, userHome string,
) (privateRootMigrationResult, error) {
	var res privateRootMigrationResult
	if w == nil || orphan == nil {
		return res, errors.New("invalid migration state")
	}
	if w.PrivateMode() != store.PrivateModeGitCommon {
		return res, fmt.Errorf("expected git-common-dir private mode, got %s", w.PrivateMode())
	}
	colocated := filepath.Clean(orphan.ColocatedPath)
	dstRootPath := filepath.Clean(w.PrivatePath())
	if store.SamePath(colocated, dstRootPath) {
		return res, errors.New("source and destination private roots are identical")
	}
	res.ColocatedPath = colocated
	res.TargetPath = dstRootPath

	err := w.Update(ctx, func(tx *store.Tx) error {
		if err := tx.CheckFence(); err != nil {
			return err
		}
		if st, sErr := os.Lstat(colocated); errors.Is(sErr, os.ErrNotExist) {
			return nil
		} else if sErr != nil {
			return sErr
		} else if st.Mode()&os.ModeSymlink != 0 || !st.IsDir() {
			return &store.Error{Code: "E_FS_UNSAFE", Message: fmt.Sprintf("colocated private path %q must be a real directory", colocated)}
		}
		if dstSt, dErr := os.Lstat(dstRootPath); dErr != nil {
			return dErr
		} else if dstSt.Mode()&os.ModeSymlink != 0 || !dstSt.IsDir() {
			return &store.Error{Code: "E_FS_UNSAFE", Message: fmt.Sprintf("target private path %q must be a real directory", dstRootPath)}
		}

		srcRoot, err := store.OpenDirPinned(colocated)
		if err != nil {
			return err
		}
		closedSrc := false
		defer func() {
			if !closedSrc {
				_ = srcRoot.Close()
			}
		}()

		if _, tErr := srcRoot.Lstat("trust.json"); tErr == nil {
			// Hard security invariant: NEVER read, copy, or promote colocated private/trust.json.
			res.IgnoredColocTrust = true
		}

		var checks []migratedFileVerify

		// 1. Preserve single-file config artifacts from colocated when missing in destination.
		for _, name := range []string{"peers.json", "visibility.json", "local_config.json"} {
			v, cErr := migrateSinglePreserveFile(srcRoot, dstRootPath, name, &res)
			if cErr != nil {
				return cErr
			}
			if v != nil {
				checks = append(checks, *v)
			}
		}

		// 2. Non-destructively merge data directories.
		mergeDirs := []struct {
			name string
			mode string // "keep_larger" | "merge_jsonl" | "preserve_dst"
		}{
			{name: "sessions", mode: "keep_larger"},
			{name: "journal", mode: "merge_jsonl"},
			{name: "erasures", mode: "keep_larger"},
			{name: "unattributed_inbox", mode: "keep_larger"},
			{name: "identity", mode: "preserve_dst"},
			{name: "cursors", mode: "preserve_dst"},
		}
		for _, d := range mergeDirs {
			subChecks, dErr := migrateDirTree(srcRoot, dstRootPath, d.name, d.mode, &res)
			if dErr != nil {
				return dErr
			}
			checks = append(checks, subChecks...)
		}

		// 3. Migrate host-controlled trust approvals from $SULA_BIO_DATA/trust/<eid>.json
		//    into <git_common_dir>/sula-bio/e/<eid>/trust.json (NEVER colocated private/trust.json).
		hostTrustPath := store.HostColocatedTrustPath(eid, hostDataDir, userHome)
		dstTrustPath := filepath.Join(dstRootPath, "trust.json")
		expectedTrustItems, trustAdded, tErr := migrateHostTrustApprovals(hostTrustPath, dstTrustPath)
		if tErr != nil {
			return tErr
		}
		res.TrustItemsAdded = trustAdded

		// 4. Drop rebuildable local/ caches in destination so subsequent reads/rebuilds
		//    index all merged sessions and entries cleanly.
		dropped, cErr := clearRebuildableLocalCacheDir(filepath.Join(dstRootPath, "local"))
		if cErr != nil {
			return cErr
		}
		res.DroppedCacheFiles = dropped

		// 5. Verify EVERY migrated file and trust approval before removing colocated private/.
		if err := verifyMigratedFiles(dstRootPath, checks); err != nil {
			return fmt.Errorf("post-migration verification failed (colocated private/ preserved): %w", err)
		}
		if len(expectedTrustItems) > 0 {
			if err := verifyMigratedTrustItems(dstTrustPath, expectedTrustItems); err != nil {
				return fmt.Errorf("post-migration trust verification failed (colocated private/ preserved): %w", err)
			}
		}

		if err := tx.CheckFence(); err != nil {
			return err
		}

		// Explicitly close srcRoot before RemoveAll so Windows releases directory handles.
		closedSrc = true
		if err := srcRoot.Close(); err != nil {
			return err
		}

		// Final guard: ensure we only remove <ledger_dir>/private and never follow a symlink.
		if !store.SamePath(filepath.Dir(colocated), w.Path()) || filepath.Base(colocated) != "private" {
			return &store.Error{Code: "E_FS_UNSAFE", Message: fmt.Sprintf("refusing to remove unexpected path %q", colocated)}
		}
		if st, sErr := os.Lstat(colocated); sErr != nil {
			if errors.Is(sErr, os.ErrNotExist) {
				return nil
			}
			return sErr
		} else if st.Mode()&os.ModeSymlink != 0 || !st.IsDir() {
			return &store.Error{Code: "E_FS_UNSAFE", Message: fmt.Sprintf("refusing to remove non-directory/symlink %q", colocated)}
		}
		return os.RemoveAll(colocated)
	})
	return res, err
}

func migrateSinglePreserveFile(srcRoot *os.Root, dstRootPath, name string, res *privateRootMigrationResult) (*migratedFileVerify, error) {
	st, err := srcRoot.Lstat(name)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if st.Mode()&os.ModeSymlink != 0 {
		return nil, &store.Error{Code: "E_FS_UNSAFE", Message: fmt.Sprintf("symbolic link rejected at colocated private/%s", name)}
	}
	if !st.Mode().IsRegular() {
		return nil, nil
	}
	dstPath := filepath.Join(dstRootPath, filepath.FromSlash(name))
	if dstSt, dErr := os.Lstat(dstPath); dErr == nil {
		if dstSt.Mode()&os.ModeSymlink != 0 || !dstSt.Mode().IsRegular() {
			return nil, &store.Error{Code: "E_FS_UNSAFE", Message: fmt.Sprintf("unsafe destination file %q", dstPath)}
		}
		res.PreservedDstFiles++
		return &migratedFileVerify{rel: name}, nil
	} else if !errors.Is(dErr, os.ErrNotExist) {
		return nil, dErr
	}
	data, err := store.ReadRegularBounded(srcRoot, name, 64<<20)
	if err != nil {
		return nil, err
	}
	if err := store.EnsureDirGroup(filepath.Dir(dstPath), 0o700, -1); err != nil {
		return nil, err
	}
	if err := store.WriteFileAtomic(dstPath, data, 0o600); err != nil {
		return nil, err
	}
	res.CopiedFiles++
	return &migratedFileVerify{
		rel:          name,
		expectSHA256: sha256Hex(data),
		minSize:      int64(len(data)),
	}, nil
}

func migrateDirTree(srcRoot *os.Root, dstRootPath, topDir, mode string, res *privateRootMigrationResult) ([]migratedFileVerify, error) {
	st, err := srcRoot.Lstat(topDir)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if st.Mode()&os.ModeSymlink != 0 {
		return nil, &store.Error{Code: "E_FS_UNSAFE", Message: fmt.Sprintf("symbolic link rejected at colocated private/%s", topDir)}
	}
	if !st.IsDir() {
		return nil, nil
	}
	var checks []migratedFileVerify
	var walk func(rel string, depth int) error
	walk = func(rel string, depth int) error {
		if depth < 0 {
			return &store.Error{Code: "E_FS_UNSAFE", Message: fmt.Sprintf("colocated private/%s nesting depth exceeded", rel)}
		}
		f, err := srcRoot.Open(rel)
		if err != nil {
			return err
		}
		entries, rErr := f.ReadDir(-1)
		_ = f.Close()
		if rErr != nil {
			return rErr
		}
		slices.SortFunc(entries, func(a, b os.DirEntry) int {
			return strings.Compare(a.Name(), b.Name())
		})
		for _, e := range entries {
			name := e.Name()
			if store.ClassifyEntryName(name) != store.EntryNormal {
				continue
			}
			childRel := path.Join(rel, name)
			cst, cErr := srcRoot.Lstat(childRel)
			if errors.Is(cErr, os.ErrNotExist) {
				continue
			}
			if cErr != nil {
				return cErr
			}
			if cst.Mode()&os.ModeSymlink != 0 {
				return &store.Error{Code: "E_FS_UNSAFE", Message: fmt.Sprintf("symbolic link rejected at colocated private/%s", childRel)}
			}
			if cst.IsDir() {
				if err := walk(childRel, depth-1); err != nil {
					return err
				}
				continue
			}
			if !cst.Mode().IsRegular() {
				continue
			}
			v, mErr := migrateOneFile(srcRoot, dstRootPath, childRel, cst.Size(), mode, res)
			if mErr != nil {
				return mErr
			}
			checks = append(checks, v)
		}
		return nil
	}
	if err := walk(topDir, 8); err != nil {
		return nil, err
	}
	return checks, nil
}

func migrateOneFile(srcRoot *os.Root, dstRootPath, rel string, srcSize int64, mode string, res *privateRootMigrationResult) (migratedFileVerify, error) {
	dstPath := filepath.Join(dstRootPath, filepath.FromSlash(rel))
	dstSt, dErr := os.Lstat(dstPath)
	if dErr != nil && !errors.Is(dErr, os.ErrNotExist) {
		return migratedFileVerify{}, dErr
	}
	dstExists := dErr == nil
	if dstExists && (dstSt.Mode()&os.ModeSymlink != 0 || !dstSt.Mode().IsRegular()) {
		return migratedFileVerify{}, &store.Error{Code: "E_FS_UNSAFE", Message: fmt.Sprintf("unsafe destination file %q", dstPath)}
	}

	if !dstExists {
		srcData, err := readAllRegularFromRoot(srcRoot, rel)
		if err != nil {
			return migratedFileVerify{}, err
		}
		if err := ensurePrivateSubdirTree(dstRootPath, path.Dir(rel)); err != nil {
			return migratedFileVerify{}, err
		}
		if err := store.WriteFileAtomic(dstPath, srcData, 0o600); err != nil {
			return migratedFileVerify{}, err
		}
		res.CopiedFiles++
		return migratedFileVerify{
			rel:          rel,
			expectSHA256: sha256Hex(srcData),
			minSize:      int64(len(srcData)),
		}, nil
	}

	switch mode {
	case "preserve_dst":
		res.PreservedDstFiles++
		return migratedFileVerify{rel: rel}, nil

	case "merge_jsonl":
		if strings.HasSuffix(rel, ".jsonl") {
			srcData, err := readAllRegularFromRoot(srcRoot, rel)
			if err != nil {
				return migratedFileVerify{}, err
			}
			dstData, err := store.ReadRegular(dstPath)
			if err != nil {
				return migratedFileVerify{}, err
			}
			merged, srcLines := mergeJSONLLines(srcData, dstData)
			if err := store.WriteFileAtomic(dstPath, merged, 0o600); err != nil {
				return migratedFileVerify{}, err
			}
			res.MergedFiles++
			return migratedFileVerify{
				rel:           rel,
				expectSHA256:  sha256Hex(merged),
				requiredLines: srcLines,
			}, nil
		}
		fallthrough

	case "keep_larger":
		if srcSize > dstSt.Size() {
			srcData, err := readAllRegularFromRoot(srcRoot, rel)
			if err != nil {
				return migratedFileVerify{}, err
			}
			if err := store.WriteFileAtomic(dstPath, srcData, 0o600); err != nil {
				return migratedFileVerify{}, err
			}
			res.MergedFiles++
			return migratedFileVerify{
				rel:          rel,
				expectSHA256: sha256Hex(srcData),
				minSize:      int64(len(srcData)),
			}, nil
		}
		res.PreservedDstFiles++
		return migratedFileVerify{
			rel:     rel,
			minSize: srcSize,
		}, nil

	default:
		return migratedFileVerify{}, fmt.Errorf("unknown migration mode %q", mode)
	}
}

func ensurePrivateSubdirTree(dstRootPath, relDir string) error {
	if relDir == "" || relDir == "." {
		return nil
	}
	cur := dstRootPath
	for _, seg := range strings.Split(relDir, "/") {
		if seg == "" || seg == "." {
			continue
		}
		cur = filepath.Join(cur, seg)
		if st, err := os.Lstat(cur); err == nil {
			if st.Mode()&os.ModeSymlink != 0 || !st.IsDir() {
				return &store.Error{Code: "E_FS_UNSAFE", Message: fmt.Sprintf("destination path %q is not a real directory", cur)}
			}
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		}
		if err := store.EnsureDirGroup(cur, 0o700, -1); err != nil {
			return err
		}
	}
	return nil
}

func readAllRegularFromRoot(root *os.Root, rel string) ([]byte, error) {
	// Cap at 512 MiB to match large session/ledger safety ceilings while rejecting unbounded streams.
	return store.ReadRegularBounded(root, rel, 512<<20)
}

func mergeJSONLLines(srcData, dstData []byte) (merged []byte, srcLines [][]byte) {
	seen := make(map[string]bool)
	var out bytes.Buffer
	appendLines := func(raw []byte, recordSrc bool) {
		for _, line := range bytes.Split(raw, []byte("\n")) {
			trimmed := bytes.TrimRight(line, "\r")
			if len(bytes.TrimSpace(trimmed)) == 0 {
				continue
			}
			if recordSrc {
				cp := append([]byte(nil), trimmed...)
				srcLines = append(srcLines, cp)
			}
			key := string(trimmed)
			if seen[key] {
				continue
			}
			seen[key] = true
			out.Write(trimmed)
			out.WriteByte('\n')
		}
	}
	appendLines(srcData, true)
	appendLines(dstData, false)
	return out.Bytes(), srcLines
}

func migrateHostTrustApprovals(hostTrustPath, dstTrustPath string) (expected []bio.TrustItem, added int, err error) {
	hostTrustPath = strings.TrimSpace(hostTrustPath)
	if hostTrustPath == "" {
		return nil, 0, nil
	}
	st, lErr := os.Lstat(hostTrustPath)
	if errors.Is(lErr, os.ErrNotExist) {
		return nil, 0, nil
	}
	if lErr != nil {
		return nil, 0, lErr
	}
	if st.Mode()&os.ModeSymlink != 0 || !st.Mode().IsRegular() {
		return nil, 0, &store.Error{Code: "E_FS_UNSAFE", Message: fmt.Sprintf("host trust file %q must be a regular non-symlink file", hostTrustPath)}
	}
	srcTF, err := bio.LoadTrustFile(hostTrustPath)
	if err != nil {
		return nil, 0, fmt.Errorf("load host trust file %q: %w", hostTrustPath, err)
	}
	if len(srcTF.Items) == 0 {
		return nil, 0, nil
	}
	dstMissing := false
	if dstSt, dErr := os.Lstat(dstTrustPath); errors.Is(dErr, os.ErrNotExist) {
		dstMissing = true
	} else if dErr != nil {
		return nil, 0, dErr
	} else if dstSt.Mode()&os.ModeSymlink != 0 || !dstSt.Mode().IsRegular() {
		return nil, 0, &store.Error{Code: "E_FS_UNSAFE", Message: fmt.Sprintf("target trust file %q must be a regular non-symlink file", dstTrustPath)}
	}
	dstTF, err := bio.LoadTrustFile(dstTrustPath)
	if err != nil {
		return nil, 0, fmt.Errorf("load target trust file %q: %w", dstTrustPath, err)
	}
	if dstTF.Format == "" {
		dstTF.Format = bio.TrustFormat
	}
	seen := make(map[string]bool, len(dstTF.Items))
	for _, item := range dstTF.Items {
		seen[item.Kind+"\x00"+item.Digest] = true
	}
	for _, item := range srcTF.Items {
		key := item.Kind + "\x00" + item.Digest
		if seen[key] {
			continue
		}
		seen[key] = true
		dstTF.Items = append(dstTF.Items, item)
		added++
	}
	if added > 0 || dstMissing {
		if err := store.EnsureDirGroup(filepath.Dir(dstTrustPath), 0o700, -1); err != nil {
			return nil, 0, err
		}
		raw, mErr := json.MarshalIndent(dstTF, "", "  ")
		if mErr != nil {
			return nil, 0, mErr
		}
		if err := store.WriteFileAtomic(dstTrustPath, append(raw, '\n'), 0o600); err != nil {
			return nil, 0, err
		}
	}
	return srcTF.Items, added, nil
}

func clearRebuildableLocalCacheDir(localDir string) (int, error) {
	st, err := os.Lstat(localDir)
	if errors.Is(err, os.ErrNotExist) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	if st.Mode()&os.ModeSymlink != 0 || !st.IsDir() {
		return 0, &store.Error{Code: "E_FS_UNSAFE", Message: fmt.Sprintf("local cache dir %q must be a real directory", localDir)}
	}
	return removeDirContentsSafely(localDir, 8)
}

func removeDirContentsSafely(dir string, maxDepth int) (int, error) {
	if maxDepth < 0 {
		return 0, &store.Error{Code: "E_FS_UNSAFE", Message: fmt.Sprintf("local cache nesting depth exceeded at %q", dir)}
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return 0, err
	}
	removed := 0
	for _, e := range entries {
		p := filepath.Join(dir, e.Name())
		st, lErr := os.Lstat(p)
		if errors.Is(lErr, os.ErrNotExist) {
			continue
		}
		if lErr != nil {
			return removed, lErr
		}
		if st.Mode()&os.ModeSymlink != 0 {
			return removed, &store.Error{Code: "E_FS_UNSAFE", Message: fmt.Sprintf("symbolic link rejected inside local cache %q", p)}
		}
		if st.IsDir() {
			sub, sErr := removeDirContentsSafely(p, maxDepth-1)
			removed += sub
			if sErr != nil {
				return removed, sErr
			}
			if err := os.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) {
				return removed, err
			}
			continue
		}
		if err := os.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) {
			return removed, err
		}
		removed++
	}
	return removed, nil
}

func verifyMigratedFiles(dstRootPath string, checks []migratedFileVerify) error {
	for _, c := range checks {
		p := filepath.Join(dstRootPath, filepath.FromSlash(c.rel))
		st, err := os.Lstat(p)
		if err != nil {
			return fmt.Errorf("missing migrated file %s: %w", c.rel, err)
		}
		if st.Mode()&os.ModeSymlink != 0 || !st.Mode().IsRegular() {
			return fmt.Errorf("migrated file %s is not a regular file", c.rel)
		}
		if c.minSize > 0 && st.Size() < c.minSize {
			return fmt.Errorf("migrated file %s size %d < expected minimum %d", c.rel, st.Size(), c.minSize)
		}
		if c.expectSHA256 != "" || len(c.requiredLines) > 0 {
			raw, rErr := store.ReadRegular(p)
			if rErr != nil {
				return fmt.Errorf("read migrated file %s: %w", c.rel, rErr)
			}
			if c.expectSHA256 != "" && sha256Hex(raw) != c.expectSHA256 {
				return fmt.Errorf("migrated file %s checksum mismatch", c.rel)
			}
			if len(c.requiredLines) > 0 {
				dstSet := make(map[string]bool)
				for _, line := range bytes.Split(raw, []byte("\n")) {
					trimmed := bytes.TrimRight(line, "\r")
					if len(bytes.TrimSpace(trimmed)) > 0 {
						dstSet[string(trimmed)] = true
					}
				}
				for _, req := range c.requiredLines {
					if !dstSet[string(req)] {
						return fmt.Errorf("migrated journal %s missing source record", c.rel)
					}
				}
			}
		}
	}
	return nil
}

func verifyMigratedTrustItems(dstTrustPath string, expected []bio.TrustItem) error {
	tf, err := bio.LoadTrustFile(dstTrustPath)
	if err != nil {
		return err
	}
	have := make(map[string]bool, len(tf.Items))
	for _, item := range tf.Items {
		have[item.Kind+"\x00"+item.Digest] = true
	}
	for _, want := range expected {
		if !have[want.Kind+"\x00"+want.Digest] {
			return fmt.Errorf("migrated trust.json missing %s:%s (%s)", want.Kind, want.Name, want.Digest)
		}
	}
	return nil
}

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}
