package autostart

import (
	"bytes"
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/tlsenjoyer/proxy-bridge/internal/fssec"
)

// RenderLaunchAgentPlist renders the macOS LaunchAgent property list XML.
func RenderLaunchAgentPlist(exePath, configPath, stateDir string, passStateDir bool) ([]byte, error) {
	args := []string{exePath, "run", "--config", configPath}
	if passStateDir && stateDir != "" {
		args = append(args, "--state-dir", stateDir)
	}

	var buf bytes.Buffer
	buf.WriteString(`<?xml version="1.0" encoding="UTF-8"?>` + "\n")
	buf.WriteString(`<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">` + "\n")
	buf.WriteString(`<plist version="1.0">` + "\n")
	buf.WriteString("<dict>\n")
	writePlistKeyString(&buf, "Label", LaunchAgentLabel)

	buf.WriteString("\t<key>ProgramArguments</key>\n\t<array>\n")
	for _, arg := range args {
		buf.WriteString("\t\t<string>")
		if err := xml.EscapeText(&buf, []byte(arg)); err != nil {
			return nil, err
		}
		buf.WriteString("</string>\n")
	}
	buf.WriteString("\t</array>\n")

	buf.WriteString("\t<key>RunAtLoad</key>\n\t<true/>\n")
	buf.WriteString("\t<key>KeepAlive</key>\n\t<true/>\n")

	if stateDir != "" {
		logPath := filepath.Join(stateDir, "proxy-bridge.launchd.log")
		writePlistKeyString(&buf, "StandardOutPath", logPath)
		writePlistKeyString(&buf, "StandardErrorPath", logPath)
	}

	buf.WriteString("</dict>\n</plist>\n")
	return buf.Bytes(), nil
}

func writePlistKeyString(buf *bytes.Buffer, key, val string) {
	buf.WriteString("\t<key>")
	_ = xml.EscapeText(buf, []byte(key))
	buf.WriteString("</key>\n\t<string>")
	_ = xml.EscapeText(buf, []byte(val))
	buf.WriteString("</string>\n")
}

func darwinPlistPath(homeDir string) string {
	return filepath.Join(homeDir, "Library", "LaunchAgents", LaunchAgentLabel+".plist")
}

func installDarwin(ctx context.Context, r resolvedOptions) (*InstallResult, error) {
	plistPath := darwinPlistPath(r.homeDir)
	if err := os.MkdirAll(filepath.Dir(plistPath), 0o700); err != nil {
		return nil, fmt.Errorf("create LaunchAgents dir: %w", err)
	}

	data, err := RenderLaunchAgentPlist(r.exePath, r.configPath, r.stateDir, r.passStateDir)
	if err != nil {
		return nil, fmt.Errorf("render LaunchAgent plist: %w", err)
	}
	if err := fssec.WriteFileOwnerOnly(plistPath, data); err != nil {
		return nil, fmt.Errorf("write LaunchAgent plist: %w", err)
	}

	res := &InstallResult{
		GOOS:          "darwin",
		ConfigPath:    r.configPath,
		StateDir:      r.stateDir,
		ArtifactPaths: []string{plistPath},
	}

	domain := "gui/" + r.userID
	_, _ = r.runner(ctx, "launchctl", "bootout", domain, plistPath)

	out, err := r.runner(ctx, "launchctl", "bootstrap", domain, plistPath)
	if err == nil {
		res.Activated = true
		return res, nil
	}

	if errors.Is(err, exec.ErrNotFound) {
		addWarning(&res.Warnings, r.stderr, "launchctl not found; wrote LaunchAgent plist without loading")
		return res, nil
	}

	// Fallback for older macOS or environments where bootstrap GUI domain isn't available.
	loadOut, loadErr := r.runner(ctx, "launchctl", "load", "-w", plistPath)
	if loadErr == nil {
		res.Activated = true
		return res, nil
	}

	if isHeadlessLaunchdErr(err, out) || isHeadlessLaunchdErr(loadErr, loadOut) {
		addWarning(&res.Warnings, r.stderr, "launchd GUI session unavailable; wrote LaunchAgent plist without loading")
		return res, nil
	}

	return nil, fmt.Errorf("launchctl bootstrap failed: %w (%s)", err, bytes.TrimSpace(out))
}

func uninstallDarwin(ctx context.Context, r resolvedOptions) (*UninstallResult, error) {
	plistPath := darwinPlistPath(r.homeDir)
	res := &UninstallResult{GOOS: "darwin"}

	domain := "gui/" + r.userID
	if _, err := r.runner(ctx, "launchctl", "bootout", domain, plistPath); err != nil {
		_, _ = r.runner(ctx, "launchctl", "unload", "-w", plistPath)
	}

	if err := removeFileIfExists(plistPath, &res.RemovedPaths); err != nil {
		return nil, err
	}
	return res, nil
}

func isHeadlessLaunchdErr(err error, out []byte) bool {
	if errors.Is(err, exec.ErrNotFound) {
		return true
	}
	lower := strings.ToLower(string(out) + " " + err.Error())
	for _, needle := range []string{
		"domain does not support",
		"input/output error",
		"bootstrap failed: 5",
		"could not find domain",
	} {
		if strings.Contains(lower, needle) {
			return true
		}
	}
	return false
}
