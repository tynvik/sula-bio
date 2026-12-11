package safeexec

import (
	"errors"
	"io"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
)

func regexpOID() *regexp.Regexp {
	return regexp.MustCompile(`^(?:[a-f0-9]{40}|[a-f0-9]{64})$`)
}

func dfArgs() []string {
	if runtime.GOOS == "linux" {
		return []string{"-klPT"}
	}
	return []string{"-klP"}
}

func validateWorkDir(path string) error {
	if !filepath.IsAbs(path) {
		return errors.New("safeexec requires an absolute working directory")
	}
	st, err := os.Lstat(path)
	if err != nil || !st.IsDir() {
		return errors.New("safeexec working directory unavailable")
	}
	return nil
}

func allowedInit(path string) error {
	if _, err := os.Lstat(filepath.Join(path, ".git")); !errors.Is(err, os.ErrNotExist) {
		return errors.New("git metadata already exists or cannot be inspected")
	}
	readOnly, err := isPathReadOnly(path)
	if err != nil {
		return errors.New("E_FS_READONLY: git initialization directory unavailable")
	}
	if readOnly {
		return errors.New("E_FS_READONLY: git initialization requires writable storage")
	}
	return nil
}

// gitDirs represents a validated Git repository metadata layout.
// For an ordinary repository commonRoot is nil and common() returns gitRoot.
// For a verified Git worktree gitRoot is the per-worktree gitdir under
// <commondir>/worktrees/<name> and commonRoot is <commondir>.
type gitDirs struct {
	gitDirPath    string
	commonDirPath string
	gitRoot       *os.Root
	commonRoot    *os.Root
	isWorktree    bool
}

func (g *gitDirs) common() *os.Root {
	if g.commonRoot != nil {
		return g.commonRoot
	}
	return g.gitRoot
}

func (g *gitDirs) close() {
	if g.commonRoot != nil {
		_ = g.commonRoot.Close()
	}
	if g.gitRoot != nil {
		_ = g.gitRoot.Close()
	}
}

// FindParentGitRoot walks upward from dir (pure Go, zero subprocesses) to find
// an enclosing Git repository root containing either a .git directory or a
// valid worktree .git gitfile.
func FindParentGitRoot(dir string) (string, bool) {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return "", false
	}
	cur := filepath.Clean(abs)
	for {
		if hasGitMetadata(cur) {
			return cur, true
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return "", false
		}
		cur = parent
	}
}

func hasGitMetadata(dir string) bool {
	st, err := os.Lstat(filepath.Join(dir, ".git"))
	if err != nil {
		return false
	}
	if st.IsDir() {
		return true
	}
	if !st.Mode().IsRegular() {
		return false
	}
	dirs, err := openGitDirs(dir)
	if err != nil {
		return false
	}
	dirs.close()
	return true
}

func openDirNoFollow(path string) (*os.Root, error) {
	before, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !before.IsDir() {
		return nil, errors.New("not a directory")
	}
	root, err := os.OpenRoot(path)
	if err != nil {
		return nil, err
	}
	after, err := root.Stat(".")
	if err != nil || !os.SameFile(before, after) {
		root.Close()
		return nil, errors.New("directory changed")
	}
	return root, nil
}

// openGitDirs opens and structurally verifies either an ordinary .git directory
// or a legitimate Git worktree .git gitfile with bidirectional verification and
// no symlink escape.
func openGitDirs(path string) (*gitDirs, error) {
	absPath, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	root, err := openDirNoFollow(absPath)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	before, err := root.Lstat(".git")
	if err != nil {
		return nil, err
	}
	if before.IsDir() {
		gitRoot, err := root.OpenRoot(".git")
		if err != nil {
			return nil, err
		}
		after, err := gitRoot.Stat(".")
		if err != nil || !os.SameFile(before, after) {
			gitRoot.Close()
			return nil, errors.New(".git changed")
		}
		p := filepath.Join(absPath, ".git")
		return &gitDirs{gitDirPath: p, commonDirPath: p, gitRoot: gitRoot}, nil
	}
	if !before.Mode().IsRegular() {
		return nil, errors.New("invalid .git entry")
	}
	raw, err := readMetadata(root, ".git", 4096)
	if err != nil {
		return nil, err
	}
	line := strings.TrimRight(string(raw), "\r\n")
	if strings.ContainsAny(line, "\r\n\x00") {
		return nil, errors.New("invalid .git file")
	}
	targetRaw, ok := strings.CutPrefix(line, "gitdir: ")
	if !ok || strings.TrimSpace(targetRaw) == "" {
		return nil, errors.New("invalid gitdir pointer")
	}
	targetPath := targetRaw
	if !filepath.IsAbs(targetPath) {
		targetPath = filepath.Join(absPath, targetPath)
	}
	targetPath = filepath.Clean(targetPath)
	// Reject any symlink on the worktree gitdir or its immediate worktrees parent.
	gitRoot, err := openDirNoFollow(targetPath)
	if err != nil {
		return nil, errors.New("invalid worktree gitdir")
	}
	worktreesDir := filepath.Dir(targetPath)
	wtParent, err := os.Lstat(worktreesDir)
	if err != nil || !wtParent.IsDir() || filepath.Base(worktreesDir) != "worktrees" {
		gitRoot.Close()
		return nil, errors.New("gitdir is not a worktree directory")
	}
	// Read commondir inside gitRoot and verify it resolves cleanly with no symlink escape.
	rawCommon, err := readMetadata(gitRoot, "commondir", 4096)
	if err != nil {
		gitRoot.Close()
		return nil, errors.New("missing worktree commondir")
	}
	commonLine := strings.TrimRight(string(rawCommon), "\r\n")
	if commonLine == "" || strings.ContainsAny(commonLine, "\r\n\x00") {
		gitRoot.Close()
		return nil, errors.New("invalid worktree commondir")
	}
	commonPath := commonLine
	if !filepath.IsAbs(commonPath) {
		commonPath = filepath.Join(targetPath, commonPath)
	}
	commonPath = filepath.Clean(commonPath)
	commonRoot, err := openDirNoFollow(commonPath)
	if err != nil {
		gitRoot.Close()
		return nil, errors.New("invalid commondir target")
	}
	// Verify targetPath is strictly <commonPath>/worktrees/<name> with no symlink escape.
	wtName := filepath.Base(targetPath)
	if wtName == "" || wtName == "." || wtName == ".." {
		gitRoot.Close()
		commonRoot.Close()
		return nil, errors.New("invalid worktree name")
	}
	wtParentSt, err := commonRoot.Lstat("worktrees")
	if err != nil || !wtParentSt.IsDir() {
		gitRoot.Close()
		commonRoot.Close()
		return nil, errors.New("commondir missing worktrees directory")
	}
	wtRel := filepath.Join("worktrees", wtName)
	wtViaCommon, err := commonRoot.Lstat(wtRel)
	if err != nil || !wtViaCommon.IsDir() {
		gitRoot.Close()
		commonRoot.Close()
		return nil, errors.New("worktree not registered under commondir")
	}
	gitDirSt, err := gitRoot.Stat(".")
	if err != nil || !os.SameFile(wtViaCommon, gitDirSt) {
		gitRoot.Close()
		commonRoot.Close()
		return nil, errors.New("worktree path does not match commondir entry")
	}
	// Bidirectional verification: <target>/gitdir must point back to this worktree's .git file.
	rawBack, err := readMetadata(gitRoot, "gitdir", 4096)
	if err != nil {
		gitRoot.Close()
		commonRoot.Close()
		return nil, errors.New("missing worktree gitdir back-reference")
	}
	backLine := strings.TrimRight(string(rawBack), "\r\n")
	if backLine == "" || strings.ContainsAny(backLine, "\r\n\x00") {
		gitRoot.Close()
		commonRoot.Close()
		return nil, errors.New("invalid worktree gitdir back-reference")
	}
	backPath := backLine
	if !filepath.IsAbs(backPath) {
		backPath = filepath.Join(targetPath, backPath)
	}
	backPath = filepath.Clean(backPath)
	backSt, err := os.Lstat(backPath)
	if err != nil || !backSt.Mode().IsRegular() || !os.SameFile(before, backSt) {
		gitRoot.Close()
		commonRoot.Close()
		return nil, errors.New("worktree back-reference mismatch")
	}
	backDirSt, err := os.Lstat(filepath.Dir(backPath))
	workDirSt, workErr := root.Stat(".")
	if err != nil || workErr != nil || !backDirSt.IsDir() || !os.SameFile(backDirSt, workDirSt) {
		gitRoot.Close()
		commonRoot.Close()
		return nil, errors.New("worktree parent directory mismatch")
	}
	return &gitDirs{
		gitDirPath:    targetPath,
		commonDirPath: commonPath,
		gitRoot:       gitRoot,
		commonRoot:    commonRoot,
		isWorktree:    true,
	}, nil
}

// checkGit allows only repositories with self-contained metadata or verified
// Git worktrees whose gitdir and commondir both pass all safety checks.
// It returns the verified GIT_DIR path to pass to Git subprocesses.
func checkGit(path string) (string, error) {
	unsafe := errors.New("unsafe-git-config")
	dirs, err := openGitDirs(path)
	if err != nil {
		return "", unsafe
	}
	defer dirs.close()
	if err := checkGitDirSafety(dirs.gitRoot, dirs.isWorktree); err != nil {
		return "", unsafe
	}
	if dirs.isWorktree {
		if err := checkGitDirSafety(dirs.commonRoot, false); err != nil {
			return "", unsafe
		}
		// If the worktree dir itself has a config file, validate it too.
		if _, err := dirs.gitRoot.Lstat("config"); err == nil {
			if err := checkGitConfig(dirs.gitRoot); err != nil {
				return "", unsafe
			}
		} else if !errors.Is(err, os.ErrNotExist) {
			return "", unsafe
		}
		if err := checkGitConfig(dirs.commonRoot); err != nil {
			return "", unsafe
		}
	} else {
		if err := checkGitConfig(dirs.gitRoot); err != nil {
			return "", unsafe
		}
	}
	return dirs.gitDirPath, nil
}

func checkGitDirSafety(git *os.Root, allowCommondir bool) error {
	unsafe := errors.New("unsafe-git-config")
	forbidden := []string{"config.worktree", "objects/info/alternates", "objects/info/http-alternates"}
	if !allowCommondir {
		forbidden = append(forbidden, "commondir")
	}
	for _, name := range forbidden {
		if _, err := git.Lstat(name); !errors.Is(err, os.ErrNotExist) {
			return unsafe
		}
	}
	for _, name := range []string{"objects", "objects/info", "objects/pack", "refs"} {
		if st, err := git.Lstat(name); err == nil && !st.IsDir() || err != nil && !errors.Is(err, os.ErrNotExist) {
			return unsafe
		}
	}
	return nil
}

func checkGitConfig(git *os.Root) error {
	unsafe := errors.New("unsafe-git-config")
	config, err := readMetadata(git, "config", 256<<10)
	if err != nil {
		return unsafe
	}
	for line := range strings.SplitSeq(strings.ToLower(string(config)), "\n") {
		key := strings.TrimSpace(line)
		if strings.HasSuffix(key, "\\") {
			return unsafe
		}
		if strings.HasPrefix(key, "[include") || strings.HasPrefix(key, "[filter") ||
			strings.HasPrefix(key, "fsmonitor") || strings.HasPrefix(key, "hookspath") ||
			strings.HasPrefix(key, "worktree") || strings.HasPrefix(key, "[alias") ||
			strings.HasPrefix(key, "partialclone") {
			return unsafe
		}
	}
	return nil
}

func readMetadata(root *os.Root, name string, maxBytes int64) ([]byte, error) {
	// Open each directory independently, since O_NOFOLLOW applies only to
	// the final component.
	for dir := path.Dir(name); dir != "."; dir = path.Dir(dir) {
		st, err := root.Lstat(dir)
		if err != nil {
			return nil, err
		}
		if !st.IsDir() {
			return nil, errors.New("invalid Git metadata directory")
		}
	}
	f, err := root.OpenFile(name, os.O_RDONLY|gitReadOnlyFlags(), 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() || st.Size() > maxBytes {
		return nil, errors.New("invalid Git metadata file")
	}
	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if int64(len(data)) > maxBytes {
		return nil, errors.New("Git metadata exceeds limit")
	}
	return data, err
}

// ReadHead reads only ordinary Git metadata (or verified worktree metadata)
// without executing Git.
func ReadHead(repoPath string) (branch, oid string, err error) {
	dirs, err := openGitDirs(repoPath)
	if err != nil {
		return "", "", err
	}
	defer dirs.close()
	head, err := readMetadata(dirs.gitRoot, "HEAD", 4096)
	if err != nil {
		return "", "", err
	}
	text := strings.TrimSpace(string(head))
	if oidPattern.MatchString(text) {
		return "", text, nil
	}
	ref, ok := strings.CutPrefix(text, "ref: ")
	branch, local := strings.CutPrefix(ref, "refs/heads/")
	if !ok || !local || branch == "" || path.Clean(ref) != ref ||
		strings.Contains(ref, "..") || strings.ContainsAny(ref, " :~^?*[\\\t\n\r\x00") {
		return "", "", errors.New("invalid Git HEAD")
	}
	value, err := readMetadata(dirs.gitRoot, ref, 4096)
	if errors.Is(err, os.ErrNotExist) && dirs.isWorktree {
		value, err = readMetadata(dirs.common(), ref, 4096)
	}
	if errors.Is(err, os.ErrNotExist) {
		packed, packedErr := readMetadata(dirs.common(), "packed-refs", 4<<20)
		if packedErr != nil && !errors.Is(packedErr, os.ErrNotExist) {
			return "", "", packedErr
		}
		for line := range strings.SplitSeq(string(packed), "\n") {
			candidate, key, found := strings.Cut(line, " ")
			if found && key == ref && oidPattern.MatchString(candidate) {
				return branch, candidate, nil
			}
		}
		return branch, "", nil
	}
	if err != nil {
		return "", "", err
	}
	oid = strings.TrimSpace(string(value))
	if !oidPattern.MatchString(oid) {
		return "", "", errors.New("invalid Git ref")
	}
	return branch, oid, nil
}

// ReadTagRefs reads refs/tags from loose refs and packed-refs without
// executing Git (including verified worktree commondir). complete is false
// when refs live in an unsupported store.
func ReadTagRefs(path string) (tags map[string]string, complete bool, err error) {
	dirs, err := openGitDirs(path)
	if err != nil {
		return nil, false, err
	}
	defer dirs.close()
	git := dirs.common()
	tags = map[string]string{}
	complete = true
	if _, err := git.Lstat("reftable"); err == nil {
		complete = false
	}
	packed, err := readMetadata(git, "packed-refs", 4<<20)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, false, err
	}
	for line := range strings.SplitSeq(string(packed), "\n") {
		oid, ref, found := strings.Cut(line, " ")
		if name, ok := strings.CutPrefix(ref, "refs/tags/"); found && ok && oidPattern.MatchString(oid) && safeRefName(name) {
			tags[name] = oid
		}
	}
	var walk func(dir string, depth int) error
	walk = func(dir string, depth int) error {
		f, err := git.Open(dir)
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		if err != nil {
			return err
		}
		names, err := f.ReadDir(1025)
		f.Close()
		if err != nil && !errors.Is(err, io.EOF) {
			return err
		}
		if len(names) > 1024 {
			complete = false
			return nil
		}
		for _, n := range names {
			if isGitParasiteName(n.Name()) {
				continue
			}
			rel := dir + "/" + n.Name()
			typ := n.Type()
			// On XFS (ftype=0) / some FUSE & NFS mounts, d_type is DT_UNKNOWN (0);
			// resolve exact file mode via Lstat rather than misclassifying as regular.
			if typ == 0 {
				st, sErr := git.Lstat(rel)
				if sErr != nil {
					complete = false
					continue
				}
				typ = st.Mode().Type()
			}
			switch {
			case typ&os.ModeSymlink != 0:
				complete = false
			case typ.IsDir() && depth > 0:
				if err := walk(rel, depth-1); err != nil {
					return err
				}
			case typ.IsRegular():
				value, err := readMetadata(git, rel, 4096)
				name := strings.TrimPrefix(rel, "refs/tags/")
				oid := strings.TrimSpace(string(value))
				if err != nil || !oidPattern.MatchString(oid) || !safeRefName(name) {
					complete = false
					continue
				}
				tags[name] = oid
			default:
				complete = false
			}
		}
		return nil
	}
	if err := walk("refs/tags", 3); err != nil {
		return nil, false, err
	}
	return tags, complete, nil
}

func isGitParasiteName(name string) bool {
	if strings.HasPrefix(name, "._") || strings.HasPrefix(name, ".nfs") {
		return true
	}
	switch strings.ToLower(name) {
	case ".ds_store", "thumbs.db", "desktop.ini":
		return true
	}
	return false
}

func safeRefName(name string) bool {
	return name != "" && len(name) <= 200 && filepath.Clean(name) == name && !strings.Contains(name, "..") &&
		!strings.ContainsAny(name, " :~^?*[\\\t\n\r\x00@")
}
