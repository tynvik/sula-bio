//go:build freebsd || openbsd || netbsd

package store

import "strings"

func platformRootPath(path string) string { return path }

func cStringInt8BSD(buf []int8) string {
	b := make([]byte, 0, len(buf))
	for _, ch := range buf {
		if ch == 0 {
			break
		}
		b = append(b, byte(ch))
	}
	return string(b)
}

func classifyBSDMount(name string, readOnly bool, dev uint64) FSCaps {
	name = strings.ToLower(strings.TrimSpace(name))
	if name == "" {
		name = "unknown"
	}
	caps := FSCaps{
		FSType:   name,
		Dev:      dev,
		ReadOnly: readOnly,
		Writable: !readOnly,
		HardLink: true,
		Flock:    true,
		FileSync: true,
		DirSync:  true,
	}
	switch name {
	case "msdosfs", "msdos", "vfat", "exfat", "cd9660", "udf":
		caps.PermClass = PermAuthoritativeNonPOSIX
		caps.POSIXPerms = false
		caps.StableInode = false
		if name == "msdosfs" || name == "msdos" || name == "vfat" || name == "exfat" {
			caps.HardLink = false
			caps.LocalTimeMtime = true
		}
	case "ufs", "ffs", "zfs", "hammer", "hammer2", "tmpfs", "mfs", "ext2fs":
		caps.PermClass = PermAuthoritativePOSIX
		caps.POSIXPerms = true
		caps.StableInode = true
	default:
		caps.PermClass = PermDynamicVFS
		caps.POSIXPerms = false
		caps.StableInode = false
	}
	return caps
}
