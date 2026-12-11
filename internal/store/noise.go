package store

import (
	"io"
	"os"
	"path/filepath"
	"strings"
)

// EntryClass categorizes directory entry names for cross-OS and sync-drive hygiene.
type EntryClass uint8

const (
	EntryNormal EntryClass = iota
	EntryTempResidue
	EntryOSParasite
	EntrySyncConflict
)

// ClassifyEntryName classifies a single directory entry base name so readers
// skip OS/sync-drive parasites without failing integrity checks, while doctor
// surfaces sync conflicts explicitly without deleting them.
func ClassifyEntryName(name string) EntryClass {
	if name == "" {
		return EntryNormal
	}
	lower := strings.ToLower(name)

	// Sync-drive conflict artifacts (never auto-deleted by doctor --fix).
	if strings.Contains(lower, ".sync-conflict-") ||
		strings.Contains(lower, "conflicted copy") ||
		strings.Contains(lower, " (conflict") {
		return EntrySyncConflict
	}

	// Temporary residues from Sula Bio or sync daemons.
	for _, pfx := range []string{
		".tmp-",
		".sula-tmp-",
		".sula-cap-",
		".sula-init-",
		".sula-migrate-",
		".lease-",
		".hb-",
		".stale-",
		".reclaim.lock",
		".clk-",
		".lock-",
		".redact-",
		".~syncthing~",
	} {
		if strings.HasPrefix(name, pfx) {
			return EntryTempResidue
		}
	}
	if strings.HasPrefix(lower, ".syncthing.") && strings.HasSuffix(lower, ".tmp") {
		return EntryTempResidue
	}
	if strings.HasSuffix(lower, ".tmp") && strings.HasPrefix(name, ".") {
		return EntryTempResidue
	}

	// Cross-OS parasitic metadata (macOS AppleDouble, Windows shell, NFS/SMB ghosts).
	if strings.HasPrefix(name, "._") {
		return EntryOSParasite
	}
	if strings.HasPrefix(name, ".nfs") || strings.HasPrefix(lower, ".smbdelete") {
		return EntryOSParasite
	}
	switch lower {
	case ".ds_store",
		"thumbs.db",
		"ehthumbs.db",
		"desktop.ini",
		"$recycle.bin",
		"system volume information",
		".spotlight-v100",
		".trashes",
		".fseventsd",
		".temporaryitems",
		".volumeicon.icns",
		".documentrevisions-v100",
		".appledouble",
		".lsoverride":
		return EntryOSParasite
	}
	return EntryNormal
}

// IsAppleDoubleMagic reports whether data starts with the AppleDouble binary
// magic header (0x00 0x05 0x16 0x07).
func IsAppleDoubleMagic(data []byte) bool {
	return len(data) >= 4 && data[0] == 0x00 && data[1] == 0x05 && data[2] == 0x16 && data[3] == 0x07
}

// IsSafeRemovableParasite reports whether rel under root is provably safe to
// remove during doctor --fix cleanup. Sync conflicts are NEVER removable.
func IsSafeRemovableParasite(root *os.Root, rel string) bool {
	base := filepath.Base(rel)
	cls := ClassifyEntryName(base)
	if cls != EntryTempResidue && cls != EntryOSParasite {
		return false
	}
	st, err := root.Lstat(rel)
	if err != nil || !st.Mode().IsRegular() {
		return false
	}
	if cls == EntryTempResidue {
		return true
	}
	lower := strings.ToLower(base)
	switch lower {
	case ".ds_store", "thumbs.db", "ehthumbs.db", "desktop.ini":
		return true
	}
	if strings.HasPrefix(base, "._") {
		// Only remove ._* if empty or carrying the AppleDouble binary magic header.
		if st.Size() == 0 {
			return true
		}
		f, err := root.Open(rel)
		if err != nil {
			return false
		}
		var hdr [4]byte
		n, _ := io.ReadFull(f, hdr[:])
		_ = f.Close()
		return n == 4 && IsAppleDoubleMagic(hdr[:])
	}
	return false
}
