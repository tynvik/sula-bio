//go:build netbsd

package observe

import "os"

func volumeSpace(_ *os.File, _ string) (total, avail uint64, degraded bool, err error) {
	// NetBSD stdlib syscall does not expose statvfs; report degraded gracefully.
	return 0, 0, true, nil
}
