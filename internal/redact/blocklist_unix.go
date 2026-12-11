//go:build unix

package redact

import (
	"errors"
	"io"
	"os"
	"syscall"
)

func privateRead(path string) ([]byte, error) {
	before, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !before.Mode().IsRegular() || before.Mode().Perm() != 0600 {
		return nil, ErrUnsafeBlocklist
	}
	file, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	st, err := file.Stat()
	if err != nil {
		return nil, err
	}
	stat, ok := st.Sys().(*syscall.Stat_t)
	if !os.SameFile(before, st) || st.Mode().Perm() != 0600 || (ok && (int(stat.Uid) != os.Geteuid() || stat.Nlink > 1)) {
		return nil, ErrUnsafeBlocklist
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
	if !st.IsDir() || st.Mode().Perm() != 0700 || int(st.Sys().(*syscall.Stat_t).Uid) != os.Geteuid() {
		return ErrUnsafeBlocklist
	}
	return nil
}

func lockBlocklist(lockPath string) (func(), error) {
	lock, err := os.OpenFile(lockPath, os.O_RDWR|os.O_CREATE|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0600)
	if err != nil {
		return nil, err
	}
	lockInfo, err := lock.Stat()
	if err != nil {
		lock.Close()
		return nil, err
	}
	lockStat, ok := lockInfo.Sys().(*syscall.Stat_t)
	if !lockInfo.Mode().IsRegular() || lockInfo.Mode().Perm() != 0600 || (ok && lockStat.Nlink > 1) {
		lock.Close()
		return nil, ErrUnsafeBlocklist
	}
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX); err != nil &&
		!errors.Is(err, syscall.ENOSYS) && !errors.Is(err, syscall.EOPNOTSUPP) && !errors.Is(err, syscall.ENOTSUP) && !errors.Is(err, syscall.ENOLCK) {
		lock.Close()
		return nil, err
	}
	return func() {
		_ = syscall.Flock(int(lock.Fd()), syscall.LOCK_UN)
		_ = lock.Close()
	}, nil
}

func chmodPrivateFile(f *os.File) error {
	return f.Chmod(0600)
}

func syncBlocklistDir(dir string) error {
	fd, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer fd.Close()
	if err := fd.Sync(); err != nil &&
		!errors.Is(err, syscall.EINVAL) && !errors.Is(err, syscall.ENOTSUP) && !errors.Is(err, syscall.EOPNOTSUPP) && !errors.Is(err, syscall.ENOSYS) && !errors.Is(err, syscall.EBADF) {
		return err
	}
	return nil
}

func createExclusivePrivateFile(abs string) (*os.File, error) {
	return os.OpenFile(abs, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0600)
}
