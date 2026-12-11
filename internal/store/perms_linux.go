package store

import "os"

const sharedDirPerm os.FileMode = os.ModeSetgid | 0o775
const requireSetgid = true
