//go:build darwin

package store

import (
	"os"
	"strings"
	"syscall"
)

const (
	darwinMntReadOnly        = 0x00000001 // MNT_RDONLY
	darwinMntLocal           = 0x00001000 // MNT_LOCAL
	darwinMntIgnoreOwnership = 0x00200000 // MNT_IGNORE_OWNERSHIP / MNT_UNKNOWNPERMISSIONS
	darwinPCCaseSensitive    = 11         // _PC_CASE_SENSITIVE
)

func platformRootPath(path string) string {
	for _, alias := range []string{"/var", "/tmp", "/etc"} {
		if path == alias || strings.HasPrefix(path, alias+"/") {
			return "/private" + path
		}
	}
	return path
}

func cStringInt8(buf []int8) string {
	b := make([]byte, 0, len(buf))
	for _, ch := range buf {
		if ch == 0 {
			break
		}
		b = append(b, byte(ch))
	}
	return string(b)
}

func inspectMountOS(fd *os.File, dev uint64) (FSCaps, error) {
	var st syscall.Statfs_t
	if err := syscall.Fstatfs(int(fd.Fd()), &st); err != nil {
		return FSCaps{}, err
	}
	caps := classifyDarwinMount(&st)
	caps.Dev = dev
	if mnt := cStringInt8(st.Mntonname[:]); mnt != "" {
		if v, err := syscall.Pathconf(mnt, darwinPCCaseSensitive); err == nil && (v == 0 || v == 1) {
			cs := v == 1
			caps.CaseSensitive = &cs
		}
	}
	return caps, nil
}

// classifyDarwinMount classifies a macOS mount into the kernel tri-state
// permission model without blocking any writable filesystem by name/magic.
func classifyDarwinMount(st *syscall.Statfs_t) FSCaps {
	name := cStringInt8(st.Fstypename[:])
	if name == "" {
		name = "unknown"
	}
	readOnly := st.Flags&darwinMntReadOnly != 0
	local := st.Flags&darwinMntLocal != 0
	ignoreOwnership := st.Flags&darwinMntIgnoreOwnership != 0

	caps := FSCaps{
		FSType:   name,
		ReadOnly: readOnly,
		Writable: !readOnly,
		HardLink: true,
		Flock:    true,
		FileSync: true,
		DirSync:  true,
	}

	switch {
	case ignoreOwnership || name == "msdos" || name == "exfat" || name == "cd9660" || name == "udf":
		caps.PermClass = PermAuthoritativeNonPOSIX
		caps.POSIXPerms = false
		caps.StableInode = false
		if name == "msdos" || name == "exfat" {
			caps.HardLink = false
			caps.LocalTimeMtime = true
		}
	case local && (name == "apfs" || name == "hfs"):
		caps.PermClass = PermAuthoritativePOSIX
		caps.POSIXPerms = true
		caps.StableInode = true
	default:
		// Network, FUSE, virtiofs, 9p, non-local mounts, or unknown VFS:
		// never blocked; capabilities adapt reactively on real operations.
		caps.PermClass = PermDynamicVFS
		caps.POSIXPerms = false
		caps.StableInode = false
	}
	return caps
}

func sameChangeTime(a, b os.FileInfo) bool {
	ca, cb := changeTime(a), changeTime(b)
	if ca == cb {
		return true
	}
	return (ca.Sec == 0 && ca.Nsec == 0) || (cb.Sec == 0 && cb.Nsec == 0)
}

func changeTime(st os.FileInfo) syscall.Timespec {
	if s, ok := st.Sys().(*syscall.Stat_t); ok && s != nil {
		return s.Ctimespec
	}
	return syscall.Timespec{}
}

func checkPlatformFileSafety(st os.FileInfo, _ *os.File) error {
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
