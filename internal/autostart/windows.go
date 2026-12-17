package autostart

import (
	"bytes"
	"context"
	"encoding/xml"
	"fmt"
	"path/filepath"
	"strings"

	"github.com/tlsenjoyer/proxy-bridge/internal/fssec"
)

const (
	windowsLauncherName = "proxy-bridge-launcher.vbs"
	windowsTaskXMLName  = "proxy-bridge-task.xml"
)

// RenderWindowsLauncherVBS generates a VBScript wrapper that launches proxy-bridge hidden (window style 0)
// via wscript.exe so no console window flashes at user logon.
func RenderWindowsLauncherVBS(exePath, configPath, stateDir string, passStateDir bool) string {
	cmdParts := []string{
		`"` + exePath + `"`,
		"run",
		"--config",
		`"` + configPath + `"`,
	}
	if passStateDir && stateDir != "" {
		cmdParts = append(cmdParts, "--state-dir", `"`+stateDir+`"`)
	}
	innerCmd := strings.Join(cmdParts, " ")
	vbsCmd := strings.ReplaceAll(innerCmd, `"`, `""`)

	return "Set shell = CreateObject(\"WScript.Shell\")\r\n" +
		fmt.Sprintf("shell.Run \"%s\", 0, False\r\n", vbsCmd)
}

// RenderWindowsTaskXML generates a non-admin Windows Task Scheduler 2.0 XML definition
// running wscript.exe on the hidden launcher at user logon.
func RenderWindowsTaskXML(userPrincipal, vbsPath, stateDir string) ([]byte, error) {
	var buf bytes.Buffer
	buf.WriteString(`<?xml version="1.0" encoding="UTF-8"?>` + "\n")
	buf.WriteString(`<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">` + "\n")

	buf.WriteString("  <RegistrationInfo>\n")
	buf.WriteString("    <Description>proxy-bridge user autostart service</Description>\n")
	buf.WriteString("  </RegistrationInfo>\n")

	buf.WriteString("  <Triggers>\n")
	buf.WriteString("    <LogonTrigger>\n")
	buf.WriteString("      <Enabled>true</Enabled>\n")
	writeXMLElement(&buf, "      ", "UserId", userPrincipal)
	buf.WriteString("    </LogonTrigger>\n")
	buf.WriteString("  </Triggers>\n")

	buf.WriteString("  <Principals>\n")
	buf.WriteString(`    <Principal id="Author">` + "\n")
	writeXMLElement(&buf, "      ", "UserId", userPrincipal)
	buf.WriteString("      <LogonType>InteractiveToken</LogonType>\n")
	buf.WriteString("      <RunLevel>LeastPrivilege</RunLevel>\n")
	buf.WriteString("    </Principal>\n")
	buf.WriteString("  </Principals>\n")

	buf.WriteString("  <Settings>\n")
	buf.WriteString("    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>\n")
	buf.WriteString("    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>\n")
	buf.WriteString("    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>\n")
	buf.WriteString("    <AllowHardTerminate>true</AllowHardTerminate>\n")
	buf.WriteString("    <StartWhenAvailable>true</StartWhenAvailable>\n")
	buf.WriteString("    <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>\n")
	buf.WriteString("    <AllowStartOnDemand>true</AllowStartOnDemand>\n")
	buf.WriteString("    <Enabled>true</Enabled>\n")
	buf.WriteString("    <Hidden>true</Hidden>\n")
	buf.WriteString("    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>\n")
	buf.WriteString("  </Settings>\n")

	buf.WriteString(`  <Actions Context="Author">` + "\n")
	buf.WriteString("    <Exec>\n")
	buf.WriteString("      <Command>wscript.exe</Command>\n")
	writeXMLElement(&buf, "      ", "Arguments", fmt.Sprintf(`//B //Nologo "%s"`, vbsPath))
	if stateDir != "" {
		writeXMLElement(&buf, "      ", "WorkingDirectory", stateDir)
	}
	buf.WriteString("    </Exec>\n")
	buf.WriteString("  </Actions>\n")
	buf.WriteString("</Task>\n")
	return buf.Bytes(), nil
}

func writeXMLElement(buf *bytes.Buffer, indent, tag, val string) {
	buf.WriteString(indent + "<" + tag + ">")
	_ = xml.EscapeText(buf, []byte(val))
	buf.WriteString("</" + tag + ">\n")
}

func windowsArtifactPaths(stateDir string) (vbsPath, xmlPath string) {
	return filepath.Join(stateDir, windowsLauncherName), filepath.Join(stateDir, windowsTaskXMLName)
}

func installWindows(ctx context.Context, r resolvedOptions) (*InstallResult, error) {
	vbsPath, xmlPath := windowsArtifactPaths(r.stateDir)

	vbs := RenderWindowsLauncherVBS(r.exePath, r.configPath, r.stateDir, r.passStateDir)
	if err := fssec.WriteFileOwnerOnly(vbsPath, []byte(vbs)); err != nil {
		return nil, fmt.Errorf("write Windows launcher script: %w", err)
	}

	taskXML, err := RenderWindowsTaskXML(r.userID, vbsPath, r.stateDir)
	if err != nil {
		return nil, fmt.Errorf("render Task Scheduler XML: %w", err)
	}
	if err := fssec.WriteFileOwnerOnly(xmlPath, taskXML); err != nil {
		return nil, fmt.Errorf("write Task Scheduler XML: %w", err)
	}

	if out, err := r.runner(ctx, "schtasks", "/Create", "/TN", ServiceName, "/XML", xmlPath, "/F"); err != nil {
		return nil, fmt.Errorf("schtasks /Create failed: %w (%s)", err, bytes.TrimSpace(out))
	}

	return &InstallResult{
		GOOS:          "windows",
		ConfigPath:    r.configPath,
		StateDir:      r.stateDir,
		ArtifactPaths: []string{vbsPath, xmlPath},
		Activated:     true,
	}, nil
}

func uninstallWindows(ctx context.Context, r resolvedOptions) (*UninstallResult, error) {
	vbsPath, xmlPath := windowsArtifactPaths(r.stateDir)
	res := &UninstallResult{GOOS: "windows"}

	_, _ = r.runner(ctx, "schtasks", "/End", "/TN", ServiceName)
	if out, err := r.runner(ctx, "schtasks", "/Delete", "/TN", ServiceName, "/F"); err != nil {
		if !isWindowsTaskNotFoundErr(err, out) {
			return nil, fmt.Errorf("schtasks /Delete failed: %w (%s)", err, bytes.TrimSpace(out))
		}
	}

	if err := removeFileIfExists(vbsPath, &res.RemovedPaths); err != nil {
		return nil, err
	}
	if err := removeFileIfExists(xmlPath, &res.RemovedPaths); err != nil {
		return nil, err
	}
	return res, nil
}

func isWindowsTaskNotFoundErr(err error, out []byte) bool {
	lower := strings.ToLower(string(out) + " " + err.Error())
	for _, needle := range []string{
		"cannot find the file specified",
		"does not exist",
		"specified task name",
		"not exist in the system",
	} {
		if strings.Contains(lower, needle) {
			return true
		}
	}
	return false
}
