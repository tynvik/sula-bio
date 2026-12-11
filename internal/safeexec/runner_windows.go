//go:build windows

package safeexec

import (
	"errors"
	"os"
	"os/exec"
	"syscall"
)

const winCreateNewProcessGroup = 0x00000200

func defaultSafeEnv(home string) []string {
	env := []string{
		"LC_ALL=C", "LANG=C", "TZ=UTC",
		"HOME=" + home, "USERPROFILE=" + home, "XDG_CONFIG_HOME=" + home,
		"GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=NUL",
		"GIT_TERMINAL_PROMPT=0", "GIT_OPTIONAL_LOCKS=0", "GIT_PAGER=cat", "GIT_NO_LAZY_FETCH=1",
		"GOTOOLCHAIN=local", "GOENV=off",
	}
	for _, key := range []string{"PATH", "SYSTEMROOT", "COMSPEC", "WINDIR"} {
		if v := os.Getenv(key); v != "" {
			env = append(env, key+"="+v)
		}
	}
	return env
}

func configureCmdProcessGroup(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: winCreateNewProcessGroup}
	cmd.Cancel = func() error {
		if cmd.Process == nil {
			return nil
		}
		return cmd.Process.Kill()
	}
}

func emptyHome() (string, func(), error) {
	home, err := os.MkdirTemp("", "sula-exec-")
	if err != nil {
		if errors.Is(err, os.ErrPermission) {
			return `C:\nonexistent`, func() {}, nil
		}
		return "", nil, err
	}
	return home, func() { _ = os.RemoveAll(home) }, nil
}
