//go:build unix

package safeexec

import (
	"errors"
	"os"
	"os/exec"
	"syscall"
)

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
