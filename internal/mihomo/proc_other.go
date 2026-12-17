//go:build !windows

package mihomo

import (
	"os/exec"
	"syscall"
)

func configureChildProc(_ *exec.Cmd) {}

func terminateChildProcess(cmd *exec.Cmd) error {
	if cmd.Process == nil {
		return nil
	}
	return cmd.Process.Signal(syscall.SIGTERM)
}
