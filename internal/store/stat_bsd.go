//go:build freebsd || openbsd || netbsd

package store

import "os"

// checkPlatformFileSafety validates BSD-specific inode invariants (symlink and
// hardlink checks are handled via stat_unix.go's fileStatMeta).
func checkPlatformFileSafety(st os.FileInfo, f *os.File) error {
	if st == nil {
		return nil
	}
	if st.Mode()&os.ModeSymlink != 0 {
		return &Error{Code: "E_FS_UNSAFE", Message: "symbolic link rejected under pinned root"}
	}
	if !st.IsDir() {
		if nlink, ok := FileNlink(st); ok && nlink > 1 {
			return &Error{Code: "E_FS_UNSAFE", Message: "hard-linked file rejected under pinned root"}
		}
	}
	return nil
}
