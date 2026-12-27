package store

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

func cleanRelative(rel string) bool {
	return CleanSlashRel(rel)
}

// OpenDirPinned opens each component and verifies it before moving to the next.
func OpenDirPinned(path string) (*os.Root, error) {
	if !filepath.IsAbs(path) {
		return nil, errors.New("absolute directory required")
	}
	return openDirPinnedOS(path)
}

func openChild(root *os.Root, name string) (*os.Root, error) {
	before, err := root.Lstat(name)
	if err != nil {
		return nil, err
	}
	if !before.IsDir() {
		return nil, errors.New("invalid directory")
	}
	if err := checkPlatformFileSafety(before, nil); err != nil {
		return nil, err
	}
	child, err := root.OpenRoot(name)
	if err != nil {
		return nil, err
	}
	after, err := child.Stat(".")
	if err != nil || !sameDirIdentity(before, after) {
		child.Close()
		return nil, errors.New("directory changed")
	}
	return child, nil
}

func sameDirIdentity(before, after os.FileInfo) bool {
	if os.SameFile(before, after) {
		return true
	}
	// Tolerate exotic FUSE drivers that synthesize Ino == 0 when both are directories.
	mb, ma := fileStatMeta(before), fileStatMeta(after)
	return mb.ok && ma.ok && mb.ino == 0 && ma.ino == 0 && before.IsDir() && after.IsDir()
}

func openParent(root *os.Root, rel string) (*os.Root, string, error) {
	if !cleanRelative(rel) {
		return nil, "", &Error{Code: "E_FS_UNSAFE", Message: "invalid store path: " + rel}
	}
	parts := strings.Split(rel, "/")
	current, err := root.OpenRoot(".")
	if err != nil {
		return nil, "", err
	}
	for _, name := range parts[:len(parts)-1] {
		next, err := openChild(current, name)
		current.Close()
		if err != nil {
			return nil, "", err
		}
		current = next
	}
	return current, parts[len(parts)-1], nil
}

// OpenRegularPinned opens rel under root with O_NOFOLLOW, rejects symlinks and
// non-regular files, and verifies Lstat/fstat identity before returning the open
// read-only handle and its FileInfo.
func OpenRegularPinned(root *os.Root, rel string) (*os.File, os.FileInfo, error) {
	parent, base, err := openParent(root, rel)
	if err != nil {
		return nil, nil, err
	}
	defer parent.Close()
	before, err := parent.Lstat(base)
	if err != nil {
		return nil, nil, err
	}
	if before.Mode()&os.ModeSymlink != 0 {
		return nil, nil, &Error{Code: "E_FS_UNSAFE", Message: "symbolic link rejected under pinned root"}
	}
	if !before.Mode().IsRegular() {
		return nil, nil, &Error{Code: "E_FS_UNSAFE", Message: "target is not a regular file"}
	}
	f, err := parent.OpenFile(base, os.O_RDONLY|openNoFollowReadFlags(), 0)
	if err != nil {
		return nil, nil, err
	}
	st, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, nil, err
	}
	if !sameRegularIdentity(st, before) || !st.Mode().IsRegular() {
		f.Close()
		return nil, nil, &Error{Code: "E_FS_UNSAFE", Message: "file identity changed during open"}
	}
	// S1-4: Verify platform-specific handle safety (Windows reparse points / hardlinks).
	if err := checkPlatformFileSafety(st, f); err != nil {
		f.Close()
		return nil, nil, err
	}
	return f, st, nil
}

// OpenSubdirPinned opens a clean slash-separated relative directory under root,
// verifying every intermediate and leaf component against symlinks and swaps.
func OpenSubdirPinned(root *os.Root, rel string) (*os.Root, error) {
	if !cleanRelative(rel) {
		return nil, &Error{Code: "E_FS_UNSAFE", Message: "invalid store path: " + rel}
	}
	parts := strings.Split(rel, "/")
	current, err := root.OpenRoot(".")
	if err != nil {
		return nil, err
	}
	for _, name := range parts {
		next, err := openChild(current, name)
		current.Close()
		if err != nil {
			return nil, err
		}
		current = next
	}
	return current, nil
}

// ReadRegularBounded pins the file, rejects special files, symlinks, and
// hardlinks (E_FS_UNSAFE), and guards against replacement or modification
// while its bytes are being read.
func ReadRegularBounded(root *os.Root, rel string, maxBytes int64) ([]byte, error) {
	parent, base, err := openParent(root, rel)
	if err != nil {
		return nil, err
	}
	defer parent.Close()
	return ReadRegularBoundedInDir(parent, base, maxBytes)
}

// ReadRegularBoundedInDir performs the exact same symlink, hardlink, O_NOFOLLOW,
// and preimage verification as ReadRegularBounded for a single leaf filename
// directly inside an already-pinned directory root (avoiding repeated parent
// directory traversal when scanning thousands of files in one shard).
func ReadRegularBoundedInDir(parent *os.Root, base string, maxBytes int64) ([]byte, error) {
	if base == "" || base == "." || base == ".." || strings.ContainsAny(base, `/\`) {
		return nil, &Error{Code: "E_FS_UNSAFE", Message: "invalid store filename: " + base}
	}
	before, err := parent.Lstat(base)
	if err != nil {
		return nil, err
	}
	if before.Mode()&os.ModeSymlink != 0 {
		return nil, &Error{Code: "E_FS_UNSAFE", Message: "symbolic link rejected under pinned root"}
	}
	if !before.Mode().IsRegular() {
		return nil, errors.New("not a regular file")
	}
	f, err := parent.OpenFile(base, os.O_RDONLY|openNoFollowReadFlags(), 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !sameRegularIdentity(st, before) || !st.Mode().IsRegular() {
		return nil, errors.New("file changed")
	}
	if maxBytes < 0 || st.Size() > maxBytes {
		return nil, fmt.Errorf("E_BUDGET: file exceeds %d bytes", maxBytes)
	}
	b, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > maxBytes {
		return nil, fmt.Errorf("E_BUDGET: file exceeds %d bytes", maxBytes)
	}
	after, err := f.Stat()
	if err != nil {
		return nil, err
	}
	current, err := parent.Lstat(base)
	if err != nil {
		return nil, err
	}
	if !samePreimage(st, after) || !samePreimage(after, current) || int64(len(b)) != st.Size() {
		return nil, errors.New("concurrent-mutation")
	}
	// Check persistent hardlink / Windows reparse safety after confirming stable preimage
	// (so a transient publish Link+Remove race reports concurrent-mutation, not E_FS_UNSAFE).
	if err := checkPlatformFileSafety(after, f); err != nil {
		return nil, err
	}
	return b, nil
}

func sameRegularIdentity(a, b os.FileInfo) bool {
	if os.SameFile(a, b) {
		return true
	}
	ma, mb := fileStatMeta(a), fileStatMeta(b)
	return ma.ok && mb.ok && ma.ino == 0 && mb.ino == 0 && a.Mode().IsRegular() && b.Mode().IsRegular()
}

func samePreimage(a, b os.FileInfo) bool {
	if !sameRegularIdentity(a, b) || a.Size() != b.Size() || !a.ModTime().Equal(b.ModTime()) {
		return false
	}
	return sameChangeTime(a, b)
}

// CopyOnRead copies a small external metadata file into a private 0700
// directory, compares the source (dev, ino, size, mtime, ctime) before and
// after, and retries up to three times. In read-only containers where TMPDIR
// is unwritable (EROFS/EACCES), it falls back transparently to bounded
// in-memory double-verified reads with zero disk writes.
func CopyOnRead(root *os.Root, rel string, maxBytes int64) ([]byte, error) {
	dir, err := os.MkdirTemp("", "sula-bio-cor-")
	if err != nil {
		if isTempDirUnavailableErr(err) {
			return copyOnReadMemory(root, rel, maxBytes)
		}
		return nil, err
	}
	defer os.RemoveAll(dir)
	if err := os.Chmod(dir, 0o700); err != nil && !isTempDirUnavailableErr(err) && !isChmodIgnorableErr(err) {
		return nil, err
	}
	var last error
	for attempt := 0; attempt < 3; attempt++ {
		data, err := copyOnce(root, rel, maxBytes, dir)
		if err == nil {
			return data, nil
		}
		if err.Error() != "concurrent-mutation" {
			return nil, err
		}
		last = err
	}
	return nil, last
}

func copyOnReadMemory(root *os.Root, rel string, maxBytes int64) ([]byte, error) {
	var last error
	for attempt := 0; attempt < 3; attempt++ {
		data, err := ReadRegularBounded(root, rel, maxBytes)
		if err == nil {
			return data, nil
		}
		if err.Error() != "concurrent-mutation" {
			return nil, err
		}
		last = err
	}
	return nil, last
}

func copyOnce(root *os.Root, rel string, maxBytes int64, dir string) ([]byte, error) {
	parent, base, err := openParent(root, rel)
	if err != nil {
		return nil, err
	}
	defer parent.Close()
	before, err := parent.Lstat(base)
	if err != nil {
		return nil, err
	}
	if before.Mode()&os.ModeSymlink != 0 {
		return nil, &Error{Code: "E_FS_UNSAFE", Message: "symbolic link rejected under pinned root"}
	}
	if !before.Mode().IsRegular() {
		return nil, errors.New("not a regular file")
	}
	if before.Size() > maxBytes {
		return nil, fmt.Errorf("E_BUDGET: file exceeds %d bytes", maxBytes)
	}
	src, err := parent.OpenFile(base, os.O_RDONLY|openNoFollowReadFlags(), 0)
	if err != nil {
		return nil, err
	}
	defer src.Close()
	st, err := src.Stat()
	if err != nil || !samePreimage(st, before) {
		return nil, errors.New("concurrent-mutation")
	}
	name, err := randomName("copy-")
	if err != nil {
		return nil, err
	}
	dstPath := filepath.Join(dir, name)
	dst, err := os.OpenFile(dstPath, os.O_RDWR|os.O_CREATE|os.O_EXCL|openNoFollowFlags(), 0o600)
	if err != nil {
		return nil, err
	}
	defer os.Remove(dstPath)
	defer dst.Close()
	n, err := io.Copy(dst, io.LimitReader(src, maxBytes+1))
	if err != nil {
		return nil, err
	}
	after, err := src.Stat()
	if err != nil {
		return nil, err
	}
	current, err := parent.Lstat(base)
	if err != nil || n != st.Size() || !samePreimage(st, after) || !samePreimage(after, current) {
		return nil, errors.New("concurrent-mutation")
	}
	if _, err := dst.Seek(0, io.SeekStart); err != nil {
		return nil, err
	}
	return io.ReadAll(dst)
}
