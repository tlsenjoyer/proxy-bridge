//go:build windows

package fssec

import (
	"bytes"
	"fmt"
	"os/exec"
	"os/user"
	"syscall"
)

const createNoWindow = 0x08000000

func restrictPath(path string, isDir bool) error {
	u, err := user.Current()
	if err != nil {
		return fmt.Errorf("resolve current Windows user: %w", err)
	}
	principal := u.Uid
	if principal == "" {
		principal = u.Username
	}
	if principal == "" {
		return fmt.Errorf("empty Windows user principal")
	}

	args := WindowsACLArgs(path, principal, isDir)
	cmd := exec.Command("icacls", args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{
		CreationFlags: createNoWindow,
	}
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("icacls failed: %w (%s)", err, bytes.TrimSpace(out))
	}
	return nil
}
