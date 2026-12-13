package store

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

var darwinParentDiskRe = regexp.MustCompile(`(?m)^(/dev/disk[0-9]+)\b`)

func runDiskImageCmdOut(args ...string) (string, error) {
	executable := "/usr/bin/hdiutil"
	devnull, _ := os.OpenFile(os.DevNull, os.O_RDWR, 0)
	if devnull != nil {
		defer devnull.Close()
	}
	outR, outW, err := os.Pipe()
	if err != nil {
		return "", err
	}
	proc, err := os.StartProcess(executable, append([]string{executable}, args...), &os.ProcAttr{
		Files: []*os.File{devnull, outW, outW},
	})
	_ = outW.Close()
	if err != nil {
		_ = outR.Close()
		return "", err
	}
	raw, _ := io.ReadAll(outR)
	_ = outR.Close()
	status, err := proc.Wait()
	out := string(raw)
	if err != nil {
		return out, err
	}
	if !status.Success() {
		return out, fmt.Errorf("%s: %s", status.String(), strings.TrimSpace(out))
	}
	return out, nil
}

func attachDiskImage(mount, dmgPath string, readOnly bool) (string, error) {
	args := []string{"attach", "-nobrowse"}
	if readOnly {
		args = append(args, "-readonly")
	}
	args = append(args, "-mountpoint", mount, dmgPath)
	out, err := runDiskImageCmdOut(args...)
	if err != nil {
		return "", err
	}
	if m := darwinParentDiskRe.FindStringSubmatch(out); len(m) == 2 {
		return m[1], nil
	}
	return "", nil
}

func detachDiskImage(diskDev, mount string) error {
	target := diskDev
	if target == "" {
		target = mount
	}
	if target == "" {
		return nil
	}
	backoffs := []time.Duration{0, 100 * time.Millisecond, 250 * time.Millisecond, 500 * time.Millisecond, time.Second, time.Second}
	var lastErr error
	for _, d := range backoffs {
		if d > 0 {
			time.Sleep(d)
		}
		if _, err := runDiskImageCmdOut("detach", "-quiet", "-force", target); err == nil {
			return nil
		} else {
			lastErr = err
		}
		if diskDev != "" && mount != "" {
			if _, err := runDiskImageCmdOut("detach", "-quiet", "-force", mount); err == nil {
				return nil
			}
		}
	}
	return lastErr
}

type mountedImg struct {
	name     string
	fs       string
	size     string
	readOnly bool
	dir      string
	mount    string
	diskDev  string
}

var volSeq atomic.Uint64

func mountFiveDarwinVolumes(t *testing.T) []mountedImg {
	t.Helper()
	specs := []struct {
		name     string
		fs       string
		size     string
		readOnly bool
	}{
		{name: "FAT32", fs: "MS-DOS FAT32", size: "128m"},
		{name: "ExFAT", fs: "ExFAT", size: "256m"},
		{name: "HFS+", fs: "HFS+", size: "128m"},
		{name: "APFS-CS", fs: "Case-sensitive APFS", size: "128m"},
		{name: "APFS-RO", fs: "APFS", size: "64m", readOnly: true},
	}
	mounts := make([]mountedImg, 0, len(specs))
	for _, spec := range specs {
		dir, err := os.MkdirTemp("", "sula-vol-"+spec.name+"-")
		if err != nil {
			t.Fatal(err)
		}
		dmgPath := filepath.Join(dir, "test.dmg")
		mount := filepath.Join(dir, "mount")
		if err := os.Mkdir(mount, 0o700); err != nil {
			_ = os.RemoveAll(dir)
			t.Fatal(err)
		}
		if _, err := runDiskImageCmdOut("create", "-quiet", "-size", spec.size, "-fs", spec.fs, "-volname", "SulaTest", "-nospotlight", dmgPath); err != nil {
			_ = os.RemoveAll(dir)
			t.Fatalf("create %s (%s): %v", spec.name, spec.fs, err)
		}
		var diskDev string
		if spec.readOnly {
			// Seed one readable file before remounting strictly read-only.
			seedDev, err := attachDiskImage(mount, dmgPath, false)
			if err != nil {
				_ = os.RemoveAll(dir)
				t.Fatalf("seed attach %s: %v", spec.name, err)
			}
			_ = os.WriteFile(filepath.Join(mount, "seeded.txt"), []byte("hello-readonly\n"), 0o600)
			if err := detachDiskImage(seedDev, mount); err != nil {
				_ = os.RemoveAll(dir)
				t.Fatalf("seed detach %s (%s): %v", spec.name, seedDev, err)
			}
			diskDev, err = attachDiskImage(mount, dmgPath, true)
			if err != nil {
				_ = os.RemoveAll(dir)
				t.Fatalf("ro attach %s: %v", spec.name, err)
			}
		} else {
			diskDev, err = attachDiskImage(mount, dmgPath, false)
			if err != nil {
				_ = os.RemoveAll(dir)
				t.Fatalf("attach %s: %v", spec.name, err)
			}
		}
		devCopy, mntCopy, dirCopy := diskDev, mount, dir
		t.Cleanup(func() {
			_ = detachDiskImage(devCopy, mntCopy)
			_ = os.RemoveAll(dirCopy)
		})
		mounts = append(mounts, mountedImg{
			name:     spec.name,
			fs:       spec.fs,
			size:     spec.size,
			readOnly: spec.readOnly,
			dir:      dir,
			mount:    mount,
			diskDev:  diskDev,
		})
	}
	return mounts
}

func TestDarwinUniversalFiveVolumes(t *testing.T) {
	mounts := mountFiveDarwinVolumes(t)
	seq := volSeq.Add(1)
	for _, img := range mounts {
		img := img
		t.Run(img.name, func(t *testing.T) {
			root, err := OpenDirPinned(img.mount)
			if err != nil {
				t.Fatal(err)
			}
			defer root.Close()

			caps, err := InspectCaps(root)
			if err != nil {
				t.Fatalf("InspectCaps: %v", err)
			}
			t.Logf("%s (%s): caps=%+v summary=%s", img.name, img.fs, caps, caps.Summary())

			if img.readOnly {
				if !caps.ReadOnly || caps.Writable {
					t.Fatalf("expected ReadOnly=true Writable=false on %s, got %+v", img.name, caps)
				}
				if h, err := OpenHome(img.mount, true, ""); err == nil {
					h.Close()
					t.Fatal("expected E_FS_READONLY on read-only DMG")
				} else if e := (*Error)(nil); !errors.As(err, &e) || e.Code != "E_FS_READONLY" {
					t.Fatalf("expected E_FS_READONLY, got %v", err)
				}
				h, err := OpenHome(img.mount, false, "")
				if err != nil {
					t.Fatalf("read-only OpenHome failed on read-only DMG: %v", err)
				}
				defer h.Close()
				data, err := ReadRegularBounded(h.Root(), "seeded.txt", 1024)
				if err != nil || string(data) != "hello-readonly\n" {
					t.Fatalf("read seeded file on read-only DMG: data=%q err=%v", string(data), err)
				}
				return
			}

			// Writable volumes: FAT32, ExFAT, HFS+, Case-sensitive APFS must all support full native read-write.
			if caps.ReadOnly || !caps.Writable {
				t.Fatalf("expected writable caps on %s, got %+v", img.name, caps)
			}
			if img.name == "FAT32" || img.name == "ExFAT" {
				if caps.PermClass != PermAuthoritativeNonPOSIX || caps.POSIXPerms || caps.HardLink || !caps.LocalTimeMtime {
					t.Fatalf("unexpected FAT/ExFAT caps: %+v", caps)
				}
			}
			if img.name == "APFS-CS" {
				if caps.CaseSensitive == nil || !*caps.CaseSensitive {
					t.Fatalf("expected CaseSensitive=true on Case-sensitive APFS, got %+v", caps)
				}
			}

			homeDir := filepath.Join(img.mount, fmt.Sprintf("home-%d", seq))
			if err := os.MkdirAll(homeDir, 0o700); err != nil {
				t.Fatal(err)
			}

			h, err := OpenHome(homeDir, true, "")
			if err != nil {
				t.Fatalf("OpenHome writable on %s failed: %v", img.name, err)
			}
			defer h.Close()

			// Full transactional write lifecycle: PublishNew, Replace, SyncExisting, cache writes.
			err = h.Update(context.Background(), func(tx *Tx) error {
				if err := tx.EnsureDir("entries"); err != nil {
					return fmt.Errorf("EnsureDir entries: %w", err)
				}
				if err := tx.PublishNew("entries/k-01.md", []byte("entry-one\n"), "op-1"); err != nil {
					return fmt.Errorf("PublishNew: %w", err)
				}
				// Re-publishing same path must fail with ErrAlreadyExists even on HardLink=false volumes.
				if err := tx.PublishNew("entries/k-01.md", []byte("dup\n"), "op-dup"); !errors.Is(err, ErrAlreadyExists) {
					return fmt.Errorf("expected ErrAlreadyExists on duplicate PublishNew, got %v", err)
				}
				if err := tx.Replace("bio.json", []byte(`{"mode":"personal","entity_id":"e1"}`+"\n"), "op-2"); err != nil {
					return fmt.Errorf("Replace 1: %w", err)
				}
				if err := tx.Replace("bio.json", []byte(`{"mode":"personal","entity_id":"e1"}`+"\n"), "op-3"); err != nil {
					return fmt.Errorf("Replace 2: %w", err)
				}
				if err := tx.SyncExisting("bio.json"); err != nil {
					return fmt.Errorf("SyncExisting: %w", err)
				}
				return nil
			})
			if err != nil {
				t.Fatalf("Update on %s failed: %v", img.name, err)
			}

			if err := h.WriteCacheFile("world_index.json", []byte(`{"ok":true}`+"\n")); err != nil {
				t.Fatalf("WriteCacheFile on %s failed: %v", img.name, err)
			}

			// Concurrent writers stress test on every real filesystem (including HardLink=false FAT32/ExFAT).
			var wg sync.WaitGroup
			errCh := make(chan error, 4)
			for i := 0; i < 4; i++ {
				wg.Add(1)
				go func(idx int) {
					defer wg.Done()
					for j := 0; j < 3; j++ {
						rel := fmt.Sprintf("entries/conc-%d-%d.md", idx, j)
						op := fmt.Sprintf("conc-%d-%d", idx, j)
						opCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
						err := h.Update(opCtx, func(tx *Tx) error {
							return tx.PublishNew(rel, []byte(fmt.Sprintf("w=%d,%d\n", idx, j)), op)
						})
						cancel()
						if err != nil {
							errCh <- err
							return
						}
					}
				}(i)
			}
			wg.Wait()
			close(errCh)
			for err := range errCh {
				t.Fatalf("concurrent Update on %s failed: %v", img.name, err)
			}

			// Verify POSIX perms enforcement: non-POSIX volumes must pass VerifyPermissionsForCaps
			// for personal ledgers, and must reject --system (ModeSystem) with E_FS_NO_POSIX_PERMS.
			rootSt, err := h.Root().Stat(".")
			if err != nil {
				t.Fatal(err)
			}
			if err := VerifyPermissionsForCaps(rootSt, 0o700, -1, h.Caps()); err != nil {
				t.Fatalf("VerifyPermissionsForCaps on %s failed: %v", img.name, err)
			}
			if h.Caps().PermClass == PermAuthoritativeNonPOSIX {
				sysDir := filepath.Join(img.mount, fmt.Sprintf("sys-%d", seq))
				if err := os.MkdirAll(sysDir, 0o750); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(sysDir, "bio.json"), []byte(`{"mode":"system","entity_id":"sys1"}`+"\n"), 0o640); err != nil {
					t.Fatal(err)
				}
				if sh, err := OpenHome(sysDir, true, ""); err == nil {
					sh.Close()
					t.Fatalf("expected E_FS_NO_POSIX_PERMS for ModeSystem on %s", img.name)
				} else if e := (*Error)(nil); !errors.As(err, &e) || e.Code != "E_FS_NO_POSIX_PERMS" {
					t.Fatalf("expected E_FS_NO_POSIX_PERMS on %s, got %v", img.name, err)
				}
			}

			// On Case-sensitive APFS, verify case-distinct files coexist cleanly.
			if img.name == "APFS-CS" {
				err := h.Update(context.Background(), func(tx *Tx) error {
					if err := tx.PublishNew("entries/CaseA.md", []byte("upper\n"), "cs-1"); err != nil {
						return err
					}
					return tx.PublishNew("entries/casea.md", []byte("lower\n"), "cs-2")
				})
				if err != nil {
					t.Fatalf("Case-sensitive APFS distinct case publish: %v", err)
				}
			}

			// Verify real binary AppleDouble parasite + sync conflict classification on the volume.
			adPath := filepath.Join(homeDir, "entries", "._k-01.md")
			adBytes := append([]byte{0x00, 0x05, 0x16, 0x07}, make([]byte, 32)...)
			if err := os.WriteFile(adPath, adBytes, 0o600); err != nil {
				t.Fatal(err)
			}
			if !IsSafeRemovableParasite(h.Root(), "entries/._k-01.md") {
				t.Fatalf("expected binary AppleDouble on %s to be recognized as removable parasite", img.name)
			}
			scPath := filepath.Join(homeDir, "entries", "k-01.sync-conflict-20261208-120000-ABC.md")
			if err := os.WriteFile(scPath, []byte("conflict\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			if IsSafeRemovableParasite(h.Root(), "entries/k-01.sync-conflict-20261208-120000-ABC.md") {
				t.Fatalf("sync conflict must NEVER be classified as removable parasite")
			}
		})
	}
}

func statfsNamed(name string, flags uint32) *syscall.Statfs_t {
	st := &syscall.Statfs_t{Flags: flags}
	for i := 0; i < len(name); i++ {
		st.Fstypename[i] = int8(name[i])
	}
	return st
}

// Verify Darwin kernel tri-state classification: no writable filesystem is ever blocked.
func TestDarwinTriStateClassification(t *testing.T) {
	const (
		ro     = darwinMntReadOnly
		local  = darwinMntLocal
		noOwn  = darwinMntIgnoreOwnership
	)

	// Authoritative POSIX: local APFS & HFS+ without MNT_IGNORE_OWNERSHIP.
	for _, fs := range []string{"apfs", "hfs"} {
		c := classifyDarwinMount(statfsNamed(fs, local))
		if c.PermClass != PermAuthoritativePOSIX || !c.POSIXPerms || !c.Writable || c.ReadOnly {
			t.Fatalf("expected PermAuthoritativePOSIX for local %s, got %+v", fs, c)
		}
		// MNT_IGNORE_OWNERSHIP downgrades even local APFS/HFS+ to AuthoritativeNonPOSIX.
		cNoOwn := classifyDarwinMount(statfsNamed(fs, local|noOwn))
		if cNoOwn.PermClass != PermAuthoritativeNonPOSIX || cNoOwn.POSIXPerms || !cNoOwn.Writable {
			t.Fatalf("expected PermAuthoritativeNonPOSIX with MNT_IGNORE_OWNERSHIP for %s, got %+v", fs, cNoOwn)
		}
		// MNT_RDONLY marks ReadOnly=true, Writable=false.
		cRO := classifyDarwinMount(statfsNamed(fs, local|ro))
		if !cRO.ReadOnly || cRO.Writable {
			t.Fatalf("expected ReadOnly for %s, got %+v", fs, cRO)
		}
	}

	// Authoritative Non-POSIX: FAT32 / ExFAT are writable with HardLink=false and LocalTimeMtime=true.
	for _, fs := range []string{"msdos", "exfat"} {
		c := classifyDarwinMount(statfsNamed(fs, local))
		if c.PermClass != PermAuthoritativeNonPOSIX || c.POSIXPerms || !c.Writable || c.HardLink || !c.LocalTimeMtime {
			t.Fatalf("unexpected caps for %s: %+v", fs, c)
		}
	}

	// Dynamic VFS: SMB, NFS, macFUSE, WebDAV, non-local APFS, unknownfs are ALL writable, never blocked.
	for _, fs := range []string{"smbfs", "nfs", "afpfs", "webdav", "macfuse", "virtiofs", "unknownfs"} {
		c := classifyDarwinMount(statfsNamed(fs, 0))
		if c.PermClass != PermDynamicVFS || !c.Writable || c.ReadOnly {
			t.Fatalf("expected writable PermDynamicVFS for %s, got %+v", fs, c)
		}
	}
	if c := classifyDarwinMount(statfsNamed("apfs", 0)); c.PermClass != PermDynamicVFS || !c.Writable {
		t.Fatalf("expected non-local apfs to be writable PermDynamicVFS, got %+v", c)
	}
}
