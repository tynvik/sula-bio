//go:build freebsd || openbsd || netbsd

package store

import "os"

const sharedDirPerm os.FileMode = 0o775
const requireSetgid = false
