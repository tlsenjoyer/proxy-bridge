package e2e_test

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func isolatedAutostartEnv(homeDir, xdgCfg, xdgCache string) []string {
	drop := map[string]bool{
		"HOME":                     true,
		"XDG_CONFIG_HOME":          true,
		"XDG_CACHE_HOME":           true,
		"XDG_RUNTIME_DIR":          true,
		"DBUS_SESSION_BUS_ADDRESS": true,
		"LOCALAPPDATA":             true,
		"USERPROFILE":              true,
	}
	var env []string
	for _, entry := range os.Environ() {
		k, _, ok := strings.Cut(entry, "=")
		if ok && drop[k] {
			continue
		}
		env = append(env, entry)
	}
	env = append(env,
		"HOME="+homeDir,
		"XDG_CONFIG_HOME="+xdgCfg,
		"XDG_CACHE_HOME="+xdgCache,
		"LOCALAPPDATA="+xdgCache,
		"USERPROFILE="+homeDir,
	)
	return env
}

func TestCLIInstallAndUninstallCycle(t *testing.T) {
	bin := buildProxyBridgeBinary(t, "")
	tmp := t.TempDir()

	homeDir := filepath.Join(tmp, "home")
	xdgCfg := filepath.Join(tmp, "xdg-config")
	xdgCache := filepath.Join(tmp, "xdg-cache")
	cfgDir := filepath.Join(tmp, "syncthing")
	if err := os.MkdirAll(homeDir, 0o700); err != nil {
		t.Fatalf("mkdir home: %v", err)
	}
	if err := os.MkdirAll(cfgDir, 0o755); err != nil {
		t.Fatalf("mkdir cfgDir: %v", err)
	}

	cfgPath := filepath.Join(cfgDir, "config.yaml")
	cfgBody := `subscription:
  url: "https://example.com/sub-install-test"
bridges:
  - "b1"
slots:
  - name: "slot-1"
    port: 21001
    exit_proxy: "socks5://installuser:installpass@203.0.113.10:1080"
    country: "US"
`
	if err := os.WriteFile(cfgPath, []byte(cfgBody), 0o644); err != nil {
		t.Fatalf("write config: %v", err)
	}

	env := isolatedAutostartEnv(homeDir, xdgCfg, xdgCache)

	// Always attempt cleanup if Windows Task Scheduler was touched.
	t.Cleanup(func() {
		cleanCmd := exec.Command(bin, "uninstall")
		cleanCmd.Env = env
		_, _ = cleanCmd.CombinedOutput()
	})

	installCmd := exec.Command(bin, "install", "--config", filepath.Join(".", "config.yaml"))
	installCmd.Dir = cfgDir
	installCmd.Env = env
	out, err := installCmd.CombinedOutput()
	if err != nil {
		t.Fatalf("proxy-bridge install failed: %v\n%s", err, string(out))
	}

	for _, secret := range []string{"installuser", "installpass", "sub-install-test"} {
		if strings.Contains(string(out), secret) {
			t.Fatalf("install output leaked secret %q:\n%s", secret, string(out))
		}
	}

	absBin, err := filepath.Abs(bin)
	if err != nil {
		t.Fatalf("abs bin: %v", err)
	}
	absCfg, err := filepath.Abs(cfgPath)
	if err != nil {
		t.Fatalf("abs cfg: %v", err)
	}
	stateDir := filepath.Join(xdgCache, "proxy-bridge")

	if runtime.GOOS != "windows" {
		if info, err := os.Stat(absCfg); err != nil || info.Mode().Perm() != 0o600 {
			t.Fatalf("config perm after install = %v (err=%v), want 0600", info.Mode().Perm(), err)
		}
		if info, err := os.Stat(stateDir); err != nil || info.Mode().Perm() != 0o700 {
			t.Fatalf("stateDir perm after install = %v (err=%v), want 0700", info.Mode().Perm(), err)
		}
	}

	var artifactPaths []string
	switch runtime.GOOS {
	case "linux":
		unitPath := filepath.Join(xdgCfg, "systemd", "user", "proxy-bridge.service")
		artifactPaths = append(artifactPaths, unitPath)
		data, err := os.ReadFile(unitPath)
		if err != nil {
			t.Fatalf("read unit: %v", err)
		}
		if !strings.Contains(string(data), absBin) || !strings.Contains(string(data), absCfg) {
			t.Fatalf("unit missing abs binary or config path:\n%s", string(data))
		}
		if info, err := os.Stat(unitPath); err != nil || info.Mode().Perm() != 0o600 {
			t.Fatalf("unit perm = %v (err=%v), want 0600", info.Mode().Perm(), err)
		}
	case "darwin":
		plistPath := filepath.Join(homeDir, "Library", "LaunchAgents", "com.tlsenjoyer.proxy-bridge.plist")
		artifactPaths = append(artifactPaths, plistPath)
		data, err := os.ReadFile(plistPath)
		if err != nil {
			t.Fatalf("read plist: %v", err)
		}
		if !strings.Contains(string(data), absBin) || !strings.Contains(string(data), absCfg) {
			t.Fatalf("plist missing abs binary or config path:\n%s", string(data))
		}
		if info, err := os.Stat(plistPath); err != nil || info.Mode().Perm() != 0o600 {
			t.Fatalf("plist perm = %v (err=%v), want 0600", info.Mode().Perm(), err)
		}
	case "windows":
		vbsPath := filepath.Join(stateDir, "proxy-bridge-launcher.vbs")
		xmlPath := filepath.Join(stateDir, "proxy-bridge-task.xml")
		artifactPaths = append(artifactPaths, vbsPath, xmlPath)
		vbsData, err := os.ReadFile(vbsPath)
		if err != nil {
			t.Fatalf("read vbs: %v", err)
		}
		if !strings.Contains(string(vbsData), absBin) || !strings.Contains(string(vbsData), absCfg) || !strings.Contains(string(vbsData), ", 0, False") {
			t.Fatalf("unexpected vbs content:\n%s", string(vbsData))
		}
		if _, err := os.Stat(xmlPath); err != nil {
			t.Fatalf("stat task xml: %v", err)
		}
	}

	uninstallCmd := exec.Command(bin, "uninstall")
	uninstallCmd.Env = env
	uOut, err := uninstallCmd.CombinedOutput()
	if err != nil {
		t.Fatalf("proxy-bridge uninstall failed: %v\n%s", err, string(uOut))
	}

	for _, p := range artifactPaths {
		if _, err := os.Stat(p); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("artifact %s still exists after uninstall (err=%v)", p, err)
		}
	}

	// Verify explicit --state-dir propagates into generated autostart artifacts and uninstall cleans it up.
	customState := filepath.Join(tmp, "custom-state")
	installCustom := exec.Command(bin, "install", "--config", cfgPath, "--state-dir", customState)
	installCustom.Env = env
	if cOut, err := installCustom.CombinedOutput(); err != nil {
		t.Fatalf("install with --state-dir failed: %v\n%s", err, string(cOut))
	}
	if runtime.GOOS == "linux" {
		unitPath := filepath.Join(xdgCfg, "systemd", "user", "proxy-bridge.service")
		data, err := os.ReadFile(unitPath)
		if err != nil {
			t.Fatalf("read unit: %v", err)
		}
		if !strings.Contains(string(data), "--state-dir") || !strings.Contains(string(data), customState) {
			t.Fatalf("unit missing custom --state-dir:\n%s", string(data))
		}
	}
	uninstallCustom := exec.Command(bin, "uninstall", "--state-dir", customState)
	uninstallCustom.Env = env
	if uOut, err := uninstallCustom.CombinedOutput(); err != nil {
		t.Fatalf("uninstall with --state-dir failed: %v\n%s", err, string(uOut))
	}
}

func TestCLIInstallValidationAndRedaction(t *testing.T) {
	bin := buildProxyBridgeBinary(t, "")
	tmp := t.TempDir()
	env := isolatedAutostartEnv(tmp, filepath.Join(tmp, "xdg-cfg"), filepath.Join(tmp, "xdg-cache"))

	missingCmd := exec.Command(bin, "install")
	missingCmd.Env = env
	if out, err := missingCmd.CombinedOutput(); err == nil {
		t.Fatalf("expected install without --config to fail; output:\n%s", string(out))
	}

	badCfg := filepath.Join(tmp, "bad.yaml")
	if err := os.WriteFile(badCfg, []byte(`subscription:
  url: "https://example.com/do-not-leak-url"
bridges:
  - "b1"
slots:
  - name: "slot-1"
    port: 21001
    exit_proxy: "baduser:badpass@203.0.113.10:1080"
    country: "US"
`), 0o600); err != nil {
		t.Fatalf("write bad config: %v", err)
	}

	badCmd := exec.Command(bin, "install", "--config", badCfg)
	badCmd.Env = env
	out, err := badCmd.CombinedOutput()
	if err == nil {
		t.Fatalf("expected install with invalid config to fail; output:\n%s", string(out))
	}
	for _, secret := range []string{"baduser", "badpass", "do-not-leak-url"} {
		if strings.Contains(string(out), secret) {
			t.Fatalf("error output leaked secret %q:\n%s", secret, string(out))
		}
	}
}
