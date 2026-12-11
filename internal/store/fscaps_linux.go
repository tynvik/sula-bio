//go:build linux

package store

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"syscall"
)

const linuxStReadOnly = 0x1 // ST_RDONLY

func platformRootPath(path string) string { return path }

func inspectMountOS(fd *os.File, dev uint64) (FSCaps, error) {
	var st syscall.Statfs_t
	if err := syscall.Fstatfs(int(fd.Fd()), &st); err != nil {
		return FSCaps{}, err
	}
	opts := linuxMountOptionsForDev(dev)
	caps := classifyLinuxMount(&st, opts)
	caps.Dev = dev
	return caps, nil
}

// classifyLinuxMount classifies a Linux mount into the kernel tri-state
// permission model without blocking any writable filesystem by magic number.
func classifyLinuxMount(st *syscall.Statfs_t, mountOpts string) FSCaps {
	readOnly := st.Flags&linuxStReadOnly != 0
	magic := uint64(st.Type)
	name := linuxFSName(magic)

	caps := FSCaps{
		FSType:    name,
		ReadOnly:  readOnly,
		Writable:  !readOnly,
		HardLink:  true,
		Flock:     true,
		FileSync:  true,
		DirSync:   true,
		IsOverlay: name == "overlay",
	}

	if hasNonPOSIXMountOpts(mountOpts) || name == "vfat" || name == "exfat" || name == "msdos" || name == "iso9660" || name == "udf" {
		caps.PermClass = PermAuthoritativeNonPOSIX
		caps.POSIXPerms = false
		caps.StableInode = false
		if name == "vfat" || name == "exfat" || name == "msdos" {
			caps.HardLink = false
			caps.LocalTimeMtime = true
		}
		return caps
	}

	switch name {
	case "ext4", "btrfs", "xfs", "zfs", "f2fs", "bcachefs", "tmpfs", "overlay", "jfs", "nilfs2", "reiserfs", "ramfs", "hfsplus":
		caps.PermClass = PermAuthoritativePOSIX
		caps.POSIXPerms = true
		// overlayfs copy-up changes st_dev/st_ino; treat its inodes as non-stable.
		caps.StableInode = name != "overlay"
		return caps
	default:
		// FUSE (rclone/s3fs/sshfs/fuseblk), 9p (WSL2 drvfs), cifs/smbfs, nfs,
		// ntfs/ntfs3 without mask options, virtiofs, ecryptfs, unknown:*:
		// never blocked; POSIXPerms converges inline on first real write.
		caps.PermClass = PermDynamicVFS
		caps.POSIXPerms = false
		caps.StableInode = false
		return caps
	}
}

func linuxFSName(magic uint64) string {
	switch magic {
	case 0xef53:
		return "ext4"
	case 0x9123683e:
		return "btrfs"
	case 0x58465342:
		return "xfs"
	case 0x2fc12fc1:
		return "zfs"
	case 0xf2f52010:
		return "f2fs"
	case 0xca451a4e:
		return "bcachefs"
	case 0x01021994:
		return "tmpfs"
	case 0x794c7630:
		return "overlay"
	case 0x4d44:
		return "vfat"
	case 0x2011bab0:
		return "exfat"
	case 0x5346544e:
		return "ntfs"
	case 0x7366746e:
		return "ntfs3"
	case 0x6969:
		return "nfs"
	case 0xff534d42:
		return "cifs"
	case 0xfe534d42:
		return "smbfs"
	case 0x65735546:
		return "fuse"
	case 0x01021997:
		return "9p"
	case 0x73717368:
		return "squashfs"
	case 0xe0f5e1e2:
		return "erofs"
	case 0x9660:
		return "iso9660"
	case 0x15013346:
		return "udf"
	case 0x482b:
		return "hfsplus"
	case 0x3153464a:
		return "jfs"
	case 0x52654973:
		return "reiserfs"
	case 0x3434:
		return "nilfs2"
	case 0xf15f:
		return "ecryptfs"
	case 0x858458f6:
		return "ramfs"
	default:
		return fmt.Sprintf("unknown:%x", magic)
	}
}

func hasNonPOSIXMountOpts(opts string) bool {
	if opts == "" {
		return false
	}
	for opt := range strings.SplitSeq(opts, ",") {
		o := strings.TrimSpace(opt)
		if o == "noperm" ||
			strings.HasPrefix(o, "fmask=") ||
			strings.HasPrefix(o, "dmask=") ||
			strings.HasPrefix(o, "umask=") ||
			strings.HasPrefix(o, "file_mode=") ||
			strings.HasPrefix(o, "dir_mode=") {
			return true
		}
	}
	return false
}

// linuxMountOptionsForDev reads /proc/self/mountinfo (read-only kernel view)
// to extract mount + superblock options for dev (major:minor).
func linuxMountOptionsForDev(dev uint64) string {
	raw, err := os.ReadFile("/proc/self/mountinfo")
	if err != nil {
		return ""
	}
	major := (dev >> 8) & 0xfff
	minor := (dev & 0xff) | ((dev >> 12) & 0xfff00)
	want := strconv.FormatUint(major, 10) + ":" + strconv.FormatUint(minor, 10)
	for line := range strings.SplitSeq(string(raw), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 10 || fields[2] != want {
			continue
		}
		sep := -1
		for i := 6; i < len(fields); i++ {
			if fields[i] == "-" {
				sep = i
				break
			}
		}
		if sep < 0 || sep+3 >= len(fields) {
			continue
		}
		return fields[5] + "," + fields[sep+3]
	}
	return ""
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
		return s.Ctim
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
