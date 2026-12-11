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
)

var procMoveFileExW = modKernel32Win.NewProc("MoveFileExW")

// renameAtomic performs atomic replacement via MoveFileExW(MOVEFILE_REPLACE_EXISTING)
// with bounded exponential backoff (up to 5 attempts, <=500ms total) on
// ERROR_SHARING_VIOLATION (32) or ERROR_ACCESS_DENIED (5) per SPEC-1.0 §3.3.
func renameAtomic(parent *os.Root, oldName, newName string) error {
	if parent == nil || oldName == "" || newName == "" ||
		strings.ContainsAny(oldName, `/\`) || strings.ContainsAny(newName, `/\`) {
		return &Error{Code: "E_FS_UNSAFE", Message: "invalid atomic rename segment"}
	}
	dir := parent.Name()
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

	// 5 attempts with bounded total delay <= 500ms (25 + 50 + 100 + 150 + 175 = 500ms).
	delays := []time.Duration{
		25 * time.Millisecond,
		50 * time.Millisecond,
		100 * time.Millisecond,
		150 * time.Millisecond,
		175 * time.Millisecond,
	}
	var lastErr error
	for attempt := 0; attempt < len(delays); attempt++ {
		r1, _, callErr := procMoveFileExW.Call(
			uintptr(unsafe.Pointer(srcPtr)),
			uintptr(unsafe.Pointer(dstPtr)),
			uintptr(winMoveFileReplaceExisting|winMoveFileWriteThrough),
		)
		if r1 != 0 {
			return nil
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

func isWindowsSharingRetryable(err error) bool {
	return errors.Is(err, winErrSharingViol) ||
		errors.Is(err, winErrAccessDenied) ||
		errors.Is(err, winErrLockViol)
}
