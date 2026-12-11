package store

import (
	"fmt"
	"os"
)

// VerifyPermissions checks strict POSIX permissions and ownership of an already
// inspected inode. A negative gid denotes a personal file.
func VerifyPermissions(st os.FileInfo, want os.FileMode, gid int) error {
	return verifyPermissions(st, want, gid, requireSetgid)
}

// VerifyPermissionsForCaps enforces strict POSIX permissions on POSIX mounts,
// skips mode enforcement on AuthoritativeNonPOSIX mounts, tolerates read-only
// non-world-writable snapshots on ReadOnly mounts, and applies safe read-only
// ownership/symlink/hardlink bounds on unprobed DynamicVFS mounts.
func VerifyPermissionsForCaps(st os.FileInfo, want os.FileMode, gid int, caps FSCaps) error {
	if caps.PermClass == PermAuthoritativeNonPOSIX {
		return nil
	}
	if caps.ReadOnly {
		return verifyReadOnlyMountPerms(st)
	}
	if caps.PermClass == PermDynamicVFS {
		if caps.Probed && !caps.POSIXPerms {
			return nil
		}
		if !caps.Probed {
			return verifyDynamicVFSUnprobed(st)
		}
	}
	return VerifyPermissions(st, want, gid)
}

// VerifyProjectTruthPermissions checks permissions for Git-tracked truth-layer
// files and directories inside an embedded personal project ledger
// (local_attachment == true && mode == "personal"). It accepts standard
// non-world-writable, non-group-writable modes (dirs: owner rwx and <= 0755;
// files: owner rw and <= 0644) while rejecting world/group-writable or special
// permission bits.
func VerifyProjectTruthPermissions(st os.FileInfo) error {
	m := fileStatMeta(st)
	if !m.ok {
		return nil
	}
	if m.uid != os.Geteuid() || st.Mode()&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 {
		return fmt.Errorf("E_PERMISSION_MISMATCH: mode %v uid %d gid %d, expected owner uid %d without special bits", st.Mode(), m.uid, m.gid, os.Geteuid())
	}
	perm := st.Mode().Perm()
	if st.IsDir() {
		if perm&0o700 != 0o700 || perm&^0o755 != 0 {
			return fmt.Errorf("E_PERMISSION_MISMATCH: mode %v uid %d gid %d, expected directory mode between 0700 and 0755", st.Mode(), m.uid, m.gid)
		}
		return nil
	}
	if perm&0o600 != 0o600 || perm&^0o644 != 0 {
		return fmt.Errorf("E_PERMISSION_MISMATCH: mode %v uid %d gid %d, expected file mode between 0600 and 0644", st.Mode(), m.uid, m.gid)
	}
	return nil
}

// VerifyProjectTruthPermissionsForCaps applies VerifyProjectTruthPermissions
// when POSIX permissions are enforced, and degrades safely on non-POSIX/ReadOnly/DynamicVFS.
func VerifyProjectTruthPermissionsForCaps(st os.FileInfo, caps FSCaps) error {
	if caps.PermClass == PermAuthoritativeNonPOSIX {
		return nil
	}
	if caps.ReadOnly {
		return verifyReadOnlyMountPerms(st)
	}
	if caps.PermClass == PermDynamicVFS {
		if caps.Probed && !caps.POSIXPerms {
			return nil
		}
		if !caps.Probed {
			return verifyDynamicVFSUnprobed(st)
		}
	}
	return VerifyProjectTruthPermissions(st)
}

// verifyReadOnlyMountPerms validates files on an immutable/read-only mount
// (Docker :ro volume, Nix store, squashfs, read-only DMG): rejects symlinks,
// special bits, and hard-linked regular files, while allowing read-only modes
// (0400..0444 / 0500..0555) and root-owned container layers.
func verifyReadOnlyMountPerms(st os.FileInfo) error {
	if st.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("E_PERMISSION_MISMATCH: symbolic link rejected")
	}
	if st.Mode()&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 {
		return fmt.Errorf("E_PERMISSION_MISMATCH: special permission bits %v rejected", st.Mode())
	}
	m := fileStatMeta(st)
	if !m.ok {
		return nil
	}
	if !st.IsDir() && m.nlink > 1 {
		return fmt.Errorf("E_PERMISSION_MISMATCH: hard-linked file (nlink=%d) rejected", m.nlink)
	}
	return nil
}

// verifyDynamicVFSUnprobed enforces read-only safety invariants on unprobed
// DynamicVFS mounts (WSL2 9p/drvfs, rclone, s3fs, SMB, NFS): owner must be
// current user or root (root-mounted FUSE/SMB), no symlinks, no setuid/sticky.
func verifyDynamicVFSUnprobed(st os.FileInfo) error {
	if st.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("E_PERMISSION_MISMATCH: symbolic link rejected")
	}
	m := fileStatMeta(st)
	if !m.ok {
		return nil
	}
	euid := os.Geteuid()
	if m.uid != euid && m.uid != 0 {
		return fmt.Errorf("E_PERMISSION_MISMATCH: uid %d does not match current user %d (or root mount) on dynamic VFS", m.uid, euid)
	}
	if !st.IsDir() && m.nlink > 1 {
		return fmt.Errorf("E_PERMISSION_MISMATCH: hard-linked file (nlink=%d) rejected", m.nlink)
	}
	return nil
}

// verifyPermissions takes the platform setgid rule as a parameter so the
// Linux contract (E_SETGID_STRIPPED) is testable on every platform.
func verifyPermissions(st os.FileInfo, want os.FileMode, gid int, setgidRequired bool) error {
	m := fileStatMeta(st)
	if !m.ok {
		return nil
	}
	if setgidRequired && want&os.ModeSetgid != 0 && st.Mode()&os.ModeSetgid == 0 {
		groups, _ := os.Getgroups()
		return fmt.Errorf("E_SETGID_STRIPPED: uid %d groups %v cannot retain setgid for gid %d; check shared group membership", os.Geteuid(), groups, gid)
	}
	if st.Mode().Perm() != want.Perm() || st.Mode()&(os.ModeSetuid|os.ModeSticky) != 0 ||
		(gid < 0 && (m.uid != os.Geteuid() || st.Mode()&os.ModeSetgid != 0)) ||
		(gid >= 0 && (m.gid != gid || !st.IsDir() && st.Mode()&os.ModeSetgid != 0)) {
		return fmt.Errorf("E_PERMISSION_MISMATCH: mode %v uid %d gid %d, expected mode %v and gid %d", st.Mode(), m.uid, m.gid, want, gid)
	}
	return nil
}

func configurePermissions(f *os.File, want os.FileMode, gid int) error {
	return configurePermissionsForCaps(f, want, gid, &FSCaps{PermClass: PermAuthoritativePOSIX, POSIXPerms: true})
}

func configurePermissionsForCaps(f *os.File, want os.FileMode, gid int, caps *FSCaps) error {
	if caps != nil {
		if caps.PermClass == PermAuthoritativeNonPOSIX {
			if gid >= 0 {
				return noPOSIXPermsFS(*caps)
			}
			return nil
		}
		if caps.PermClass == PermDynamicVFS {
			if !caps.Probed {
				if st, err := f.Stat(); err == nil && st.Mode().IsRegular() {
					caps.POSIXPerms = probePOSIXPermsOnFile(f)
					caps.Probed = true
				}
			}
			if !caps.POSIXPerms {
				if gid >= 0 {
					return noPOSIXPermsFS(*caps)
				}
				return nil
			}
		}
	}
	st, err := f.Stat()
	if err != nil {
		return err
	}
	m := fileStatMeta(st)
	if gid >= 0 && m.ok && m.gid != gid {
		if err := f.Chown(-1, gid); err != nil {
			return fmt.Errorf("E_PERMISSION_MISMATCH: set group %d: %w", gid, err)
		}
		st, err = f.Stat()
		if err != nil {
			return err
		}
	}
	if err := VerifyPermissions(st, want, gid); err == nil {
		return nil
	}
	if !requireSetgid && gid >= 0 && st.IsDir() {
		want |= st.Mode() & os.ModeSetgid
	}
	if err := f.Chmod(want); err != nil {
		return err
	}
	st, err = f.Stat()
	if err != nil {
		return err
	}
	return VerifyPermissions(st, want, gid)
}

func groupForParent(path string, shared bool) (int, error) {
	if !shared {
		return -1, nil
	}
	st, err := os.Stat(path)
	if err != nil {
		return -1, err
	}
	m := fileStatMeta(st)
	if !m.ok {
		return -1, nil
	}
	return m.gid, nil
}
