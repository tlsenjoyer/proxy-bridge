package autostart

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/tlsenjoyer/proxy-bridge/internal/fssec"
)

const systemdUnitName = ServiceName + ".service"

// RenderSystemdUnit renders the systemd --user unit file content.
func RenderSystemdUnit(exePath, configPath, stateDir string, passStateDir bool) string {
	execParts := []string{
		systemdQuoteArg(exePath),
		"run",
		"--config",
		systemdQuoteArg(configPath),
	}
	if passStateDir && stateDir != "" {
		execParts = append(execParts, "--state-dir", systemdQuoteArg(stateDir))
	}

	return fmt.Sprintf(`[Unit]
Description=proxy-bridge local proxy slot service
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=%s
Restart=on-failure
RestartSec=5

[Install]
WantedBy=default.target
`, strings.Join(execParts, " "))
}

func systemdQuoteArg(arg string) string {
	s := strings.ReplaceAll(arg, `%`, `%%`)
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, `"`, `\"`)
	return `"` + s + `"`
}

func linuxUnitPaths(homeDir, xdgConfigHome string) (unitDir, unitPath, wantsLink string) {
	cfgRoot := xdgConfigHome
	if cfgRoot == "" {
		cfgRoot = filepath.Join(homeDir, ".config")
	}
	unitDir = filepath.Join(cfgRoot, "systemd", "user")
	unitPath = filepath.Join(unitDir, systemdUnitName)
	wantsLink = filepath.Join(unitDir, "default.target.wants", systemdUnitName)
	return unitDir, unitPath, wantsLink
}

func installLinux(ctx context.Context, r resolvedOptions) (*InstallResult, error) {
	unitDir, unitPath, _ := linuxUnitPaths(r.homeDir, r.xdgConfigHome)
	if err := os.MkdirAll(unitDir, 0o700); err != nil {
		return nil, fmt.Errorf("create systemd user dir: %w", err)
	}

	unitContent := RenderSystemdUnit(r.exePath, r.configPath, r.stateDir, r.passStateDir)
	if err := fssec.WriteFileOwnerOnly(unitPath, []byte(unitContent)); err != nil {
		return nil, fmt.Errorf("write systemd unit: %w", err)
	}

	res := &InstallResult{
		GOOS:          "linux",
		ConfigPath:    r.configPath,
		StateDir:      r.stateDir,
		ArtifactPaths: []string{unitPath},
	}

	if out, err := r.runner(ctx, "systemctl", "--user", "daemon-reload"); err != nil {
		if !isHeadlessSystemdErr(err, out) {
			return nil, fmt.Errorf("systemctl --user daemon-reload failed: %w (%s)", err, bytes.TrimSpace(out))
		}
		if errors.Is(err, exec.ErrNotFound) {
			addWarning(&res.Warnings, r.stderr, "systemctl not found; wrote user unit without activating systemd --user")
			return res, nil
		}
		if enOut, enErr := r.runner(ctx, "systemctl", "--user", "enable", systemdUnitName); enErr == nil {
			res.Activated = true
			return res, nil
		} else if isHeadlessSystemdErr(enErr, enOut) {
			addWarning(&res.Warnings, r.stderr, "systemd --user session unavailable; wrote user unit without starting service")
			return res, nil
		} else {
			return nil, fmt.Errorf("systemctl --user enable failed: %w (%s)", enErr, bytes.TrimSpace(enOut))
		}
	}

	if out, err := r.runner(ctx, "systemctl", "--user", "enable", "--now", systemdUnitName); err != nil {
		if !isHeadlessSystemdErr(err, out) {
			return nil, fmt.Errorf("systemctl --user enable --now failed: %w (%s)", err, bytes.TrimSpace(out))
		}
		if _, enErr := r.runner(ctx, "systemctl", "--user", "enable", systemdUnitName); enErr == nil {
			res.Activated = true
			return res, nil
		}
		addWarning(&res.Warnings, r.stderr, "systemd --user session unavailable; wrote user unit without activating")
		return res, nil
	}

	res.Activated = true
	return res, nil
}

func uninstallLinux(ctx context.Context, r resolvedOptions) (*UninstallResult, error) {
	_, unitPath, wantsLink := linuxUnitPaths(r.homeDir, r.xdgConfigHome)
	res := &UninstallResult{GOOS: "linux"}

	busAvailable := true
	if out, err := r.runner(ctx, "systemctl", "--user", "disable", "--now", systemdUnitName); err != nil {
		if isHeadlessSystemdErr(err, out) {
			busAvailable = false
			if !errors.Is(err, exec.ErrNotFound) {
				if dOut, dErr := r.runner(ctx, "systemctl", "--user", "disable", systemdUnitName); dErr != nil && !isIgnorableSystemdUninstallErr(dErr, dOut) {
					return nil, fmt.Errorf("systemctl --user disable failed: %w (%s)", dErr, bytes.TrimSpace(dOut))
				}
			}
		} else if !isIgnorableSystemdUninstallErr(err, out) {
			return nil, fmt.Errorf("systemctl --user disable --now failed: %w (%s)", err, bytes.TrimSpace(out))
		}
	}

	if err := removeFileIfExists(wantsLink, &res.RemovedPaths); err != nil {
		return nil, err
	}
	if err := removeFileIfExists(unitPath, &res.RemovedPaths); err != nil {
		return nil, err
	}

	if busAvailable {
		_, _ = r.runner(ctx, "systemctl", "--user", "daemon-reload")
	}

	return res, nil
}

func isHeadlessSystemdErr(err error, out []byte) bool {
	if errors.Is(err, exec.ErrNotFound) {
		return true
	}
	lower := strings.ToLower(string(out) + " " + err.Error())
	for _, needle := range []string{
		"failed to connect to bus",
		"not been booted with systemd",
		"no such file or directory",
		"no medium found",
		"xdg_runtime_dir",
		"dbus",
	} {
		if strings.Contains(lower, needle) {
			return true
		}
	}
	return false
}

func isIgnorableSystemdUninstallErr(err error, out []byte) bool {
	if isHeadlessSystemdErr(err, out) {
		return true
	}
	lower := strings.ToLower(string(out) + " " + err.Error())
	for _, needle := range []string{
		"not loaded",
		"not found",
		"does not exist",
		"no such file",
	} {
		if strings.Contains(lower, needle) {
			return true
		}
	}
	return false
}
