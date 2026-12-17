//go:build !windows

package autostart

import "os/exec"

func configureCmd(_ *exec.Cmd) {}
