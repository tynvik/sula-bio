//go:build windows

package redact

import (
	"io"
	"os"
	"syscall"
	"unsafe"
)

const (
	winReparsePointAttr      = 0x0400
	winLockfileExclusiveLock = 0x00000002
)

var (
	modKernel32Redact   = syscall.NewLazyDLL("kernel32.dll")
	procLockFileExRed   = modKernel32Redact.NewProc("LockFileEx")
	procUnlockFileExRed = modKernel32Redact.NewProc("UnlockFileEx")
)

func checkWinSafeFile(st os.FileInfo, f *os.File) error {
	if st != nil {
		if st.Mode()&os.ModeSymlink != 0 {
			return ErrUnsafeBlocklist
		}
		if raw, ok := st.Sys().(*syscall.Win32FileAttributeData); ok && raw != nil {
			if raw.FileAttributes&winReparsePointAttr != 0 {
				return ErrUnsafeBlocklist
			}
		}
	}
	if f != nil {
		var bh syscall.ByHandleFileInformation
		if err := syscall.GetFileInformationByHandle(syscall.Handle(f.Fd()), &bh); err == nil {
			if bh.FileAttributes&winReparsePointAttr != 0 || bh.NumberOfLinks > 1 {
				return ErrUnsafeBlocklist
			}
		}
	}
	return nil
}

func privateRead(path string) ([]byte, error) {
	before, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !before.Mode().IsRegular() {
		return nil, ErrUnsafeBlocklist
	}
	if err := checkWinSafeFile(before, nil); err != nil {
		return nil, err
	}
	file, err := os.OpenFile(path, os.O_RDONLY, 0)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	st, err := file.Stat()
	if err != nil {
		return nil, err
	}
	if !os.SameFile(before, st) || !st.Mode().IsRegular() {
		return nil, ErrUnsafeBlocklist
	}
	if err := checkWinSafeFile(st, file); err != nil {
		return nil, err
	}
	data, err := io.ReadAll(io.LimitReader(file, MaxBlocklistBytes+1))
	if len(data) > MaxBlocklistBytes {
		return nil, ErrUnsafeBlocklist
	}
	return data, err
}

func verifyBlocklistDir(dir string) error {
	st, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	if !st.IsDir() {
		return ErrUnsafeBlocklist
	}
	if raw, ok := st.Sys().(*syscall.Win32FileAttributeData); ok && raw != nil {
		if raw.FileAttributes&winReparsePointAttr != 0 {
			return ErrUnsafeBlocklist
		}
	}
	return nil
}

func lockBlocklist(lockPath string) (func(), error) {
	lock, err := os.OpenFile(lockPath, os.O_RDWR|os.O_CREATE, 0600)
	if err != nil {
		return nil, err
	}
	lockInfo, err := lock.Stat()
	if err != nil || !lockInfo.Mode().IsRegular() {
		lock.Close()
		return nil, ErrUnsafeBlocklist
	}
	if err := checkWinSafeFile(lockInfo, lock); err != nil {
		lock.Close()
		return nil, err
	}
	var ov syscall.Overlapped
	_, _, _ = procLockFileExRed.Call(
		uintptr(lock.Fd()),
		uintptr(winLockfileExclusiveLock),
		0,
		1,
		0,
		uintptr(unsafe.Pointer(&ov)),
	)
	return func() {
		var uov syscall.Overlapped
		_, _, _ = procUnlockFileExRed.Call(
			uintptr(lock.Fd()),
			0,
			1,
			0,
			uintptr(unsafe.Pointer(&uov)),
		)
		_ = lock.Close()
	}, nil
}

func chmodPrivateFile(_ *os.File) error {
	return nil
}

func syncBlocklistDir(_ string) error {
	return nil
}

func createExclusivePrivateFile(abs string) (*os.File, error) {
	return os.OpenFile(abs, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
}
