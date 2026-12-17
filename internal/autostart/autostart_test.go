package autostart_test

import (
	"context"
	"encoding/xml"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/tlsenjoyer/proxy-bridge/internal/autostart"
)

func writeValidConfig(t *testing.T, dir string) string {
	t.Helper()
	cfgPath := filepath.Join(dir, "config.yaml")
	content := `subscription:
  url: "https://sub.example.com/top-secret-token"
bridges:
  - "b1"
slots:
  - name: "slot-1"
    port: 21001
    exit_proxy: "socks5://secretuser:secretpass@203.0.113.10:1080"
    country: "US"
`
	if err := os.WriteFile(cfgPath, []byte(content), 0o644); err != nil {
		t.Fatalf("write config: %v", err)
	}
	return cfgPath
}

type recordedCall struct {
	name string
	args []string
}

type fakeRunner struct {
	calls []recordedCall
	fn    func(name string, args ...string) ([]byte, error)
}

func (f *fakeRunner) run(_ context.Context, name string, args ...string) ([]byte, error) {
	cp := append([]string(nil), args...)
	f.calls = append(f.calls, recordedCall{name: name, args: cp})
	if f.fn != nil {
		return f.fn(name, args...)
	}
	return nil, nil
}

func TestInstallAndUninstallLinux(t *testing.T) {
	tmp := t.TempDir()
	cfgPath := writeValidConfig(t, tmp)
	xdgCfg := filepath.Join(tmp, "xdg-config")
	stateDir := filepath.Join(tmp, "state")
	exePath := filepath.Join(tmp, "bin with spaces", "proxy-bridge")

	runner := &fakeRunner{}
	res, err := autostart.Install(context.Background(), autostart.Options{
		GOOS:           "linux",
		ConfigPath:     cfgPath,
		ExecutablePath: exePath,
		StateDir:       stateDir,
		HomeDir:        tmp,
		XDGConfigHome:  xdgCfg,
		Runner:         runner.run,
	})
	if err != nil {
		t.Fatalf("Install linux: %v", err)
	}
	if !res.Activated {
		t.Fatalf("expected Activated=true")
	}

	unitPath := filepath.Join(xdgCfg, "systemd", "user", "proxy-bridge.service")
	data, err := os.ReadFile(unitPath)
	if err != nil {
		t.Fatalf("read unit: %v", err)
	}
	unit := string(data)
	if !strings.Contains(unit, `"`+exePath+`" run --config "`+cfgPath+`"`) {
		t.Fatalf("unit missing quoted ExecStart:\n%s", unit)
	}
	if strings.Contains(unit, "sudo") || strings.Contains(unit, "User=root") {
		t.Fatalf("unit must not request admin privileges:\n%s", unit)
	}
	if !strings.Contains(unit, "WantedBy=default.target") {
		t.Fatalf("unit missing WantedBy=default.target:\n%s", unit)
	}

	if runtime.GOOS != "windows" {
		if info, err := os.Stat(unitPath); err != nil || info.Mode().Perm() != 0o600 {
			t.Fatalf("unit perm = %v (err=%v), want 0600", info.Mode().Perm(), err)
		}
		if info, err := os.Stat(cfgPath); err != nil || info.Mode().Perm() != 0o600 {
			t.Fatalf("config perm = %v (err=%v), want 0600", info.Mode().Perm(), err)
		}
		if info, err := os.Stat(stateDir); err != nil || info.Mode().Perm() != 0o700 {
			t.Fatalf("stateDir perm = %v (err=%v), want 0700", info.Mode().Perm(), err)
		}
	}

	if len(runner.calls) != 2 {
		t.Fatalf("expected 2 systemctl calls, got %+v", runner.calls)
	}
	if runner.calls[0].name != "systemctl" || strings.Join(runner.calls[0].args, " ") != "--user daemon-reload" {
		t.Fatalf("call[0] = %+v", runner.calls[0])
	}
	if runner.calls[1].name != "systemctl" || strings.Join(runner.calls[1].args, " ") != "--user enable --now proxy-bridge.service" {
		t.Fatalf("call[1] = %+v", runner.calls[1])
	}

	// Simulate wants symlink too, verify uninstall cleans both unit and symlink.
	wantsDir := filepath.Join(xdgCfg, "systemd", "user", "default.target.wants")
	if err := os.MkdirAll(wantsDir, 0o700); err != nil {
		t.Fatalf("mkdir wants: %v", err)
	}
	wantsLink := filepath.Join(wantsDir, "proxy-bridge.service")
	if err := os.WriteFile(wantsLink, []byte("stub"), 0o600); err != nil {
		t.Fatalf("write wants stub: %v", err)
	}

	runner.calls = nil
	if _, err := autostart.Uninstall(context.Background(), autostart.Options{
		GOOS:          "linux",
		StateDir:      stateDir,
		HomeDir:       tmp,
		XDGConfigHome: xdgCfg,
		Runner:        runner.run,
	}); err != nil {
		t.Fatalf("Uninstall linux: %v", err)
	}

	if _, err := os.Stat(unitPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected unit file removed, stat err=%v", err)
	}
	if _, err := os.Stat(wantsLink); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected wants symlink removed, stat err=%v", err)
	}
	if len(runner.calls) == 0 || runner.calls[0].name != "systemctl" {
		t.Fatalf("expected systemctl disable call, got %+v", runner.calls)
	}
}

func TestInstallLinuxHeadlessGraceful(t *testing.T) {
	tmp := t.TempDir()
	cfgPath := writeValidConfig(t, tmp)
	xdgCfg := filepath.Join(tmp, "xdg-config")
	stateDir := filepath.Join(tmp, "state")

	runner := &fakeRunner{
		fn: func(name string, args ...string) ([]byte, error) {
			return []byte("Failed to connect to bus: No medium found"), exec.ErrNotFound
		},
	}

	res, err := autostart.Install(context.Background(), autostart.Options{
		GOOS:           "linux",
		ConfigPath:     cfgPath,
		ExecutablePath: "/usr/local/bin/proxy-bridge",
		StateDir:       stateDir,
		HomeDir:        tmp,
		XDGConfigHome:  xdgCfg,
		Runner:         runner.run,
	})
	if err != nil {
		t.Fatalf("expected headless install to succeed gracefully, got %v", err)
	}
	if res.Activated {
		t.Fatalf("expected Activated=false when systemctl unavailable")
	}
	if len(res.Warnings) == 0 {
		t.Fatalf("expected warning in headless mode")
	}
	unitPath := filepath.Join(xdgCfg, "systemd", "user", "proxy-bridge.service")
	if _, err := os.Stat(unitPath); err != nil {
		t.Fatalf("expected unit file created even in headless mode: %v", err)
	}
}

func TestInstallLinuxSystemctlFallbacksAndErrors(t *testing.T) {
	tmp := t.TempDir()
	cfgPath := writeValidConfig(t, tmp)
	xdgCfg := filepath.Join(tmp, "xdg-config")
	stateDir := filepath.Join(tmp, "state")

	// 1. daemon-reload fails with bus error, offline `enable` succeeds.
	runner := &fakeRunner{
		fn: func(name string, args ...string) ([]byte, error) {
			if len(args) >= 2 && args[1] == "daemon-reload" {
				return []byte("Failed to connect to bus"), errors.New("exit status 1")
			}
			return nil, nil
		},
	}
	res, err := autostart.Install(context.Background(), autostart.Options{
		GOOS:           "linux",
		ConfigPath:     cfgPath,
		ExecutablePath: "/opt/100%good/proxy-bridge",
		StateDir:       stateDir,
		PassStateDir:   true,
		HomeDir:        tmp,
		XDGConfigHome:  xdgCfg,
		Runner:         runner.run,
	})
	if err != nil {
		t.Fatalf("expected offline enable fallback to succeed: %v", err)
	}
	if !res.Activated {
		t.Fatalf("expected Activated=true when offline enable succeeds")
	}
	unitBytes, err := os.ReadFile(res.ArtifactPaths[0])
	if err != nil {
		t.Fatalf("read unit: %v", err)
	}
	unit := string(unitBytes)
	if !strings.Contains(unit, "100%%good") {
		t.Fatalf("expected %% escaped as %%%% in systemd ExecStart:\n%s", unit)
	}
	if !strings.Contains(unit, `--state-dir "`+stateDir+`"`) {
		t.Fatalf("expected --state-dir in ExecStart:\n%s", unit)
	}

	// 2. Non-headless systemctl error must fail Install.
	errRunner := &fakeRunner{
		fn: func(name string, args ...string) ([]byte, error) {
			return []byte("Access denied"), errors.New("exit status 1")
		},
	}
	if _, err := autostart.Install(context.Background(), autostart.Options{
		GOOS:           "linux",
		ConfigPath:     cfgPath,
		ExecutablePath: "/usr/local/bin/proxy-bridge",
		StateDir:       stateDir,
		HomeDir:        tmp,
		XDGConfigHome:  xdgCfg,
		Runner:         errRunner.run,
	}); err == nil {
		t.Fatalf("expected non-headless systemctl error to fail Install")
	}
}

func TestInstallDarwinHeadlessFallback(t *testing.T) {
	tmp := t.TempDir()
	cfgPath := writeValidConfig(t, tmp)
	stateDir := filepath.Join(tmp, "state")

	runner := &fakeRunner{
		fn: func(name string, args ...string) ([]byte, error) {
			if len(args) > 0 && args[0] == "bootstrap" {
				return []byte("Bootstrap failed: 5: Input/output error"), errors.New("exit status 5")
			}
			if len(args) > 0 && args[0] == "load" {
				return []byte("Domain does not support specified action"), errors.New("exit status 1")
			}
			return nil, nil
		},
	}
	res, err := autostart.Install(context.Background(), autostart.Options{
		GOOS:           "darwin",
		ConfigPath:     cfgPath,
		ExecutablePath: "/usr/local/bin/proxy-bridge",
		StateDir:       stateDir,
		PassStateDir:   true,
		HomeDir:        tmp,
		UserID:         "501",
		Runner:         runner.run,
	})
	if err != nil {
		t.Fatalf("expected headless darwin install to succeed: %v", err)
	}
	if res.Activated || len(res.Warnings) == 0 {
		t.Fatalf("expected Activated=false and warning, got Activated=%v Warnings=%v", res.Activated, res.Warnings)
	}
	plistBytes, err := os.ReadFile(res.ArtifactPaths[0])
	if err != nil {
		t.Fatalf("read plist: %v", err)
	}
	if !strings.Contains(string(plistBytes), "<string>--state-dir</string>") {
		t.Fatalf("expected --state-dir in plist:\n%s", string(plistBytes))
	}
}

func TestUninstallWindowsNotFoundIsIdempotent(t *testing.T) {
	tmp := t.TempDir()
	stateDir := filepath.Join(tmp, "state")
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	vbsPath := filepath.Join(stateDir, "proxy-bridge-launcher.vbs")
	if err := os.WriteFile(vbsPath, []byte("stub"), 0o600); err != nil {
		t.Fatalf("write vbs: %v", err)
	}

	runner := &fakeRunner{
		fn: func(name string, args ...string) ([]byte, error) {
			return []byte("ERROR: The system cannot find the file specified."), errors.New("exit status 1")
		},
	}
	if _, err := autostart.Uninstall(context.Background(), autostart.Options{
		GOOS:     "windows",
		StateDir: stateDir,
		HomeDir:  tmp,
		Runner:   runner.run,
	}); err != nil {
		t.Fatalf("expected idempotent windows uninstall, got %v", err)
	}
	if _, err := os.Stat(vbsPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected vbs removed, stat err=%v", err)
	}
}

func TestInstallAndUninstallDarwin(t *testing.T) {
	tmp := t.TempDir()
	cfgPath := writeValidConfig(t, tmp)
	stateDir := filepath.Join(tmp, "state")
	exePath := "/Applications/Proxy & Bridge/proxy-bridge"

	runner := &fakeRunner{}
	res, err := autostart.Install(context.Background(), autostart.Options{
		GOOS:           "darwin",
		ConfigPath:     cfgPath,
		ExecutablePath: exePath,
		StateDir:       stateDir,
		HomeDir:        tmp,
		UserID:         "501",
		Runner:         runner.run,
	})
	if err != nil {
		t.Fatalf("Install darwin: %v", err)
	}
	if !res.Activated {
		t.Fatalf("expected Activated=true")
	}

	plistPath := filepath.Join(tmp, "Library", "LaunchAgents", "com.tlsenjoyer.proxy-bridge.plist")
	data, err := os.ReadFile(plistPath)
	if err != nil {
		t.Fatalf("read plist: %v", err)
	}

	var xmlCheck any
	if err := xml.Unmarshal(data, &xmlCheck); err != nil {
		t.Fatalf("invalid plist XML: %v\n%s", err, string(data))
	}
	plist := string(data)
	for _, want := range []string{
		"<string>com.tlsenjoyer.proxy-bridge</string>",
		"<string>/Applications/Proxy &amp; Bridge/proxy-bridge</string>",
		"<string>run</string>",
		"<string>--config</string>",
		"<string>" + cfgPath + "</string>",
		"<key>RunAtLoad</key>",
		"<key>KeepAlive</key>",
		"<true/>",
	} {
		if !strings.Contains(plist, want) {
			t.Fatalf("plist missing %q:\n%s", want, plist)
		}
	}
	if strings.Contains(plist, "sudo") || strings.Contains(plist, "Privileged") {
		t.Fatalf("plist must not request admin privileges:\n%s", plist)
	}

	if len(runner.calls) != 2 {
		t.Fatalf("expected 2 launchctl calls (bootout + bootstrap), got %+v", runner.calls)
	}
	if runner.calls[1].name != "launchctl" || runner.calls[1].args[0] != "bootstrap" || runner.calls[1].args[1] != "gui/501" {
		t.Fatalf("unexpected launchctl bootstrap call: %+v", runner.calls[1])
	}

	runner.calls = nil
	if _, err := autostart.Uninstall(context.Background(), autostart.Options{
		GOOS:     "darwin",
		StateDir: stateDir,
		HomeDir:  tmp,
		UserID:   "501",
		Runner:   runner.run,
	}); err != nil {
		t.Fatalf("Uninstall darwin: %v", err)
	}
	if _, err := os.Stat(plistPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected plist removed, stat err=%v", err)
	}
	if len(runner.calls) == 0 || runner.calls[0].name != "launchctl" || runner.calls[0].args[0] != "bootout" {
		t.Fatalf("expected launchctl bootout call, got %+v", runner.calls)
	}
}

func TestInstallAndUninstallWindows(t *testing.T) {
	tmp := t.TempDir()
	cfgPath := writeValidConfig(t, tmp)
	stateDir := filepath.Join(tmp, "state")
	exePath := `C:\Users\Alice\Proxy Bridge\proxy-bridge.exe`

	runner := &fakeRunner{}
	res, err := autostart.Install(context.Background(), autostart.Options{
		GOOS:           "windows",
		ConfigPath:     cfgPath,
		ExecutablePath: exePath,
		StateDir:       stateDir,
		HomeDir:        tmp,
		UserID:         "S-1-5-21-100-200-300-1001",
		Runner:         runner.run,
	})
	if err != nil {
		t.Fatalf("Install windows: %v", err)
	}
	if !res.Activated {
		t.Fatalf("expected Activated=true")
	}

	vbsPath := filepath.Join(stateDir, "proxy-bridge-launcher.vbs")
	vbsBytes, err := os.ReadFile(vbsPath)
	if err != nil {
		t.Fatalf("read vbs: %v", err)
	}
	vbs := string(vbsBytes)
	if !strings.Contains(vbs, `CreateObject("WScript.Shell")`) {
		t.Fatalf("vbs missing WScript.Shell:\n%s", vbs)
	}
	if !strings.Contains(vbs, `, 0, False`) {
		t.Fatalf("vbs must hide console window (, 0, False):\n%s", vbs)
	}
	if !strings.Contains(vbs, `""`+exePath+`"" run --config ""`+cfgPath+`""`) {
		t.Fatalf("vbs missing quoted command:\n%s", vbs)
	}

	xmlPath := filepath.Join(stateDir, "proxy-bridge-task.xml")
	xmlBytes, err := os.ReadFile(xmlPath)
	if err != nil {
		t.Fatalf("read task xml: %v", err)
	}
	var parsedTask struct {
		Triggers struct {
			LogonTrigger struct {
				Enabled bool   `xml:"Enabled"`
				UserId  string `xml:"UserId"`
			} `xml:"LogonTrigger"`
		} `xml:"Triggers"`
		Principals struct {
			Principal struct {
				UserId    string `xml:"UserId"`
				LogonType string `xml:"LogonType"`
				RunLevel  string `xml:"RunLevel"`
			} `xml:"Principal"`
		} `xml:"Principals"`
		Settings struct {
			Hidden             bool   `xml:"Hidden"`
			ExecutionTimeLimit string `xml:"ExecutionTimeLimit"`
		} `xml:"Settings"`
		Actions struct {
			Exec struct {
				Command          string `xml:"Command"`
				Arguments        string `xml:"Arguments"`
				WorkingDirectory string `xml:"WorkingDirectory"`
			} `xml:"Exec"`
		} `xml:"Actions"`
	}
	if err := xml.Unmarshal(xmlBytes, &parsedTask); err != nil {
		t.Fatalf("invalid Task Scheduler XML: %v\n%s", err, string(xmlBytes))
	}
	taskXML := string(xmlBytes)
	if strings.Contains(taskXML, "HighestAvailable") {
		t.Fatalf("task XML must not request HighestAvailable elevation:\n%s", taskXML)
	}
	if parsedTask.Principals.Principal.RunLevel != "LeastPrivilege" {
		t.Fatalf("RunLevel = %q, want LeastPrivilege", parsedTask.Principals.Principal.RunLevel)
	}
	if parsedTask.Principals.Principal.LogonType != "InteractiveToken" {
		t.Fatalf("LogonType = %q, want InteractiveToken", parsedTask.Principals.Principal.LogonType)
	}
	if parsedTask.Principals.Principal.UserId != "S-1-5-21-100-200-300-1001" {
		t.Fatalf("Principal UserId = %q", parsedTask.Principals.Principal.UserId)
	}
	if !parsedTask.Triggers.LogonTrigger.Enabled || parsedTask.Triggers.LogonTrigger.UserId != "S-1-5-21-100-200-300-1001" {
		t.Fatalf("unexpected LogonTrigger: %+v", parsedTask.Triggers.LogonTrigger)
	}
	if !parsedTask.Settings.Hidden || parsedTask.Settings.ExecutionTimeLimit != "PT0S" {
		t.Fatalf("unexpected Settings: %+v", parsedTask.Settings)
	}
	if parsedTask.Actions.Exec.Command != "wscript.exe" {
		t.Fatalf("Exec.Command = %q, want wscript.exe", parsedTask.Actions.Exec.Command)
	}
	wantArgsAttr := `//B //Nologo "` + vbsPath + `"`
	if parsedTask.Actions.Exec.Arguments != wantArgsAttr {
		t.Fatalf("Exec.Arguments = %q, want %q", parsedTask.Actions.Exec.Arguments, wantArgsAttr)
	}
	if parsedTask.Actions.Exec.WorkingDirectory != stateDir {
		t.Fatalf("Exec.WorkingDirectory = %q, want %q", parsedTask.Actions.Exec.WorkingDirectory, stateDir)
	}

	if len(runner.calls) != 1 || runner.calls[0].name != "schtasks" {
		t.Fatalf("expected 1 schtasks call, got %+v", runner.calls)
	}
	gotArgs := strings.Join(runner.calls[0].args, " ")
	wantArgs := "/Create /TN proxy-bridge /XML " + xmlPath + " /F"
	if gotArgs != wantArgs {
		t.Fatalf("schtasks args = %q, want %q", gotArgs, wantArgs)
	}

	runner.calls = nil
	if _, err := autostart.Uninstall(context.Background(), autostart.Options{
		GOOS:     "windows",
		StateDir: stateDir,
		HomeDir:  tmp,
		Runner:   runner.run,
	}); err != nil {
		t.Fatalf("Uninstall windows: %v", err)
	}
	if _, err := os.Stat(vbsPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected vbs removed, stat err=%v", err)
	}
	if _, err := os.Stat(xmlPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected task xml removed, stat err=%v", err)
	}
	if len(runner.calls) != 2 {
		t.Fatalf("expected 2 schtasks uninstall calls (End + Delete), got %+v", runner.calls)
	}
	if strings.Join(runner.calls[1].args, " ") != "/Delete /TN proxy-bridge /F" {
		t.Fatalf("unexpected schtasks delete args: %+v", runner.calls[1])
	}
}

func TestInstallRejectsInvalidConfigWithoutSecretsOrArtifacts(t *testing.T) {
	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "bad.yaml")
	badCfg := `subscription:
  url: "https://sub.example.com/do-not-leak-sub"
bridges:
  - "b1"
slots:
  - name: "slot-1"
    port: 21001
    exit_proxy: "supersecretuser:supersecretpass@203.0.113.10:1080"
    country: "US"
`
	if err := os.WriteFile(cfgPath, []byte(badCfg), 0o600); err != nil {
		t.Fatalf("write bad config: %v", err)
	}

	xdgCfg := filepath.Join(tmp, "xdg-config")
	stateDir := filepath.Join(tmp, "state")
	_, err := autostart.Install(context.Background(), autostart.Options{
		GOOS:           "linux",
		ConfigPath:     cfgPath,
		ExecutablePath: "/usr/local/bin/proxy-bridge",
		StateDir:       stateDir,
		HomeDir:        tmp,
		XDGConfigHome:  xdgCfg,
		Runner:         (&fakeRunner{}).run,
	})
	if err == nil {
		t.Fatalf("expected Install to fail on invalid config")
	}
	msg := err.Error()
	for _, secret := range []string{"supersecretuser", "supersecretpass", "do-not-leak-sub"} {
		if strings.Contains(msg, secret) {
			t.Fatalf("error leaked secret %q: %s", secret, msg)
		}
	}
	unitPath := filepath.Join(xdgCfg, "systemd", "user", "proxy-bridge.service")
	if _, statErr := os.Stat(unitPath); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("unit file should not be created on invalid config")
	}
}
