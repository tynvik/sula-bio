//go:build unix

package safeexec

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
)

var systemDirs = []string{"/usr/bin", "/bin", "/usr/sbin", "/sbin", "/opt/homebrew/bin", "/usr/local/bin"}

func defaultWorkDir() string { return "/" }

func validVerifyBinaryMode(st os.FileInfo) bool {
	return st.Mode().IsRegular() && st.Mode().Perm()&0111 != 0 && st.Mode().Perm()&0002 == 0
}

func lookPathOS(name string) (string, error) {
	for _, dir := range systemDirs {
		path := filepath.Join(dir, name)
		resolved, err := filepath.EvalSymlinks(path)
		if err != nil || !protectedExecutable(path, resolved) {
			continue
		}
		return path, nil
	}
	return "", fmt.Errorf("%s executable unavailable", name)
}

func protectedExecutable(path, resolved string) bool {
	file, err := os.Lstat(resolved)
	if err != nil || !file.Mode().IsRegular() || file.Mode().Perm()&0111 == 0 || file.Mode().Perm()&0002 != 0 {
		return false
	}
	for _, parent := range []string{filepath.Dir(path), filepath.Dir(resolved)} {
		for {
			st, err := os.Stat(parent)
			if err != nil || !st.IsDir() || st.Mode().Perm()&0002 != 0 {
				return false
			}
			next := filepath.Dir(parent)
			if next == parent {
				break
			}
			parent = next
		}
	}
	return true
}

func defaultSafeEnv(home string) []string {
	return []string{
		"LC_ALL=C", "LANG=C", "TZ=UTC", "PATH=/usr/bin:/bin:/usr/sbin:/sbin", "HOME=" + home,
		"XDG_CONFIG_HOME=" + home, "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null",
		"GIT_TERMINAL_PROMPT=0", "GIT_OPTIONAL_LOCKS=0", "GIT_PAGER=cat", "GIT_NO_LAZY_FETCH=1",
		"GOTOOLCHAIN=local", "GOENV=off",
	}
}

func configureCmdProcessGroup(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error {
		return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
	}
}

func emptyHome() (string, func(), error) {
	const systemEmpty = "/var/empty"
	if st, err := os.Stat(systemEmpty); err == nil && st.IsDir() && st.Mode().Perm()&0022 == 0 {
		if sys, ok := st.Sys().(*syscall.Stat_t); ok && sys != nil && sys.Uid == 0 && os.Geteuid() != 0 {
			if entries, err := os.ReadDir(systemEmpty); err == nil && len(entries) == 0 {
				return systemEmpty, func() {}, nil
			}
		}
	}
	home, err := os.MkdirTemp("", "sula-exec-")
	if err != nil {
		if errors.Is(err, syscall.EROFS) || errors.Is(err, syscall.EACCES) || errors.Is(err, syscall.EPERM) || errors.Is(err, os.ErrPermission) {
			return "/nonexistent", func() {}, nil
		}
		return "", nil, err
	}
	cleanup := func() { _ = os.Remove(home) }
	if err := os.Chmod(home, 0o500); err != nil && !errors.Is(err, syscall.EPERM) && !errors.Is(err, syscall.ENOTSUP) {
		cleanup()
		return "", nil, err
	}
	return home, cleanup, nil
}
