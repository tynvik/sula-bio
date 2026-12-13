//go:build windows

package store

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"
	"unsafe"
)

const (
	winMoveFileReplaceExisting = 0x1
	winMoveFileWriteThrough    = 0x8
	winErrAccessDenied         = syscall.Errno(5)
	winErrFileExists           = syscall.Errno(80)
	winErrAlreadyExists        = syscall.Errno(183)
)

var procMoveFileExW = modKernel32Win.NewProc("MoveFileExW")

// verifyPinnedParentIdentity ensures the pinned *os.Root directory handle still
// matches the path returned by parent.Name() before issuing a path-based MoveFileExW.
func verifyPinnedParentIdentity(parent *os.Root) (string, error) {
	dir := parent.Name()
	if dir == "" {
		return "", nil
	}
	stPinned, err := parent.Stat(".")
	if err != nil {
		return "", err
	}
	stPath, err := os.Lstat(dir)
	if err != nil {
		return "", err
	}
	if !os.SameFile(stPinned, stPath) {
		return "", &Error{Code: "E_ENTITY_CHANGED", Message: "pinned parent directory identity changed before rename"}
	}
	return dir, nil
}

func moveFileExAtomic(parent *os.Root, oldName, newName string, replaceExisting bool, fence func() error) error {
	if parent == nil || oldName == "" || newName == "" ||
		strings.ContainsAny(oldName, `/\`) || strings.ContainsAny(newName, `/\`) {
		return &Error{Code: "E_FS_UNSAFE", Message: "invalid atomic rename segment"}
	}
	flags := uintptr(winMoveFileWriteThrough)
	if replaceExisting {
		flags |= uintptr(winMoveFileReplaceExisting)
	}

	// 5 attempts with bounded total delay <= 500ms; re-verify BOTH pinned parent
	// directory identity AND lease fence before EVERY attempt (S1-5).
	delays := []time.Duration{
		25 * time.Millisecond,
		50 * time.Millisecond,
		100 * time.Millisecond,
		150 * time.Millisecond,
		175 * time.Millisecond,
	}
	var lastErr error
	for attempt := 0; attempt < len(delays); attempt++ {
		if fence != nil {
			if err := fence(); err != nil {
				return err
			}
		}
		dir, err := verifyPinnedParentIdentity(parent)
		if err != nil {
			return err
		}
		if dir == "" {
			return parent.Rename(oldName, newName)
		}
		srcPath := filepath.Join(dir, oldName)
		dstPath := filepath.Join(dir, newName)
		srcPtr, err := syscall.UTF16PtrFromString(srcPath)
		if err != nil {
			return err
		}
		dstPtr, err := syscall.UTF16PtrFromString(dstPath)
		if err != nil {
			return err
		}
		r1, _, callErr := procMoveFileExW.Call(
			uintptr(unsafe.Pointer(srcPtr)),
			uintptr(unsafe.Pointer(dstPtr)),
			flags,
		)
		if r1 != 0 {
			return nil
		}
		if !replaceExisting && (errors.Is(callErr, winErrAlreadyExists) || errors.Is(callErr, winErrFileExists) || errors.Is(callErr, os.ErrExist)) {
			return ErrAlreadyExists
		}
		lastErr = callErr
		if !isWindowsSharingRetryable(callErr) {
			return lastErr
		}
		if attempt < len(delays)-1 {
			time.Sleep(delays[attempt])
		}
	}
	return lastErr
}

// renameAtomic performs atomic replacement via MoveFileExW(MOVEFILE_REPLACE_EXISTING|MOVEFILE_WRITE_THROUGH).
func renameAtomic(parent *os.Root, oldName, newName string) error {
	return moveFileExAtomic(parent, oldName, newName, true, nil)
}

func renameAtomicFenced(parent *os.Root, oldName, newName string, fence func() error) error {
	return moveFileExAtomic(parent, oldName, newName, true, fence)
}

// renameNewOnlyAtomic performs atomic non-overwriting publish via MoveFileExW(MOVEFILE_WRITE_THROUGH)
// without MOVEFILE_REPLACE_EXISTING, returning ErrAlreadyExists atomically on collision.
func renameNewOnlyAtomic(parent *os.Root, oldName, newName string) error {
	return moveFileExAtomic(parent, oldName, newName, false, nil)
}

func renameNewOnlyAtomicFenced(parent *os.Root, oldName, newName string, fence func() error) error {
	return moveFileExAtomic(parent, oldName, newName, false, fence)
}

func isWindowsSharingRetryable(err error) bool {
	return errors.Is(err, winErrSharingViol) ||
		errors.Is(err, winErrAccessDenied) ||
		errors.Is(err, winErrLockViol)
}
