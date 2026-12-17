package mihomo

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
)

const EnvBinaryPath = "PROXY_BRIDGE_MIHOMO_BIN"

// BinaryName returns the expected Mihomo child executable name for the current OS.
func BinaryName() string {
	if runtime.GOOS == "windows" {
		return "proxy-bridge-mihomo.exe"
	}
	return "proxy-bridge-mihomo"
}

// FindBinary locates proxy-bridge-mihomo via explicit flag, env var, alongside the
// current executable, or in PATH.
func FindBinary(explicit string) (string, error) {
	if p := strings.TrimSpace(explicit); p != "" {
		if err := verifyExecutableFile(p); err != nil {
			return "", fmt.Errorf("--mihomo-bin %q: %w", p, err)
		}
		return p, nil
	}

	if p := strings.TrimSpace(os.Getenv(EnvBinaryPath)); p != "" {
		if err := verifyExecutableFile(p); err != nil {
			return "", fmt.Errorf("%s %q: %w", EnvBinaryPath, p, err)
		}
		return p, nil
	}

	name := BinaryName()
	if exe, err := os.Executable(); err == nil {
		sibling := filepath.Join(filepath.Dir(exe), name)
		if err := verifyExecutableFile(sibling); err == nil {
			return sibling, nil
		}
	}

	if p, err := exec.LookPath(name); err == nil {
		return p, nil
	}

	return "", fmt.Errorf("%s not found (checked --mihomo-bin, %s, executable directory, and PATH)", name, EnvBinaryPath)
}

func verifyExecutableFile(path string) error {
	info, err := os.Stat(path)
	if err != nil {
		return err
	}
	if info.IsDir() {
		return fmt.Errorf("path is a directory, not a binary")
	}
	if runtime.GOOS != "windows" && info.Mode()&0o111 == 0 {
		return fmt.Errorf("binary is not executable")
	}
	return nil
}
