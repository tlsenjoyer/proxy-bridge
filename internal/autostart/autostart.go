package autostart

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"

	"github.com/tlsenjoyer/proxy-bridge/internal/config"
	"github.com/tlsenjoyer/proxy-bridge/internal/daemon"
	"github.com/tlsenjoyer/proxy-bridge/internal/fssec"
)

const (
	// ServiceName is the user service / Task Scheduler task name.
	ServiceName = "proxy-bridge"
	// LaunchAgentLabel is the macOS LaunchAgent label.
	LaunchAgentLabel = "com.tlsenjoyer.proxy-bridge"
)

// RunFunc executes an external service manager command (systemctl, launchctl, schtasks).
type RunFunc func(ctx context.Context, name string, args ...string) ([]byte, error)

// Options configures user-level autostart installation or removal.
type Options struct {
	GOOS           string
	ConfigPath     string
	ExecutablePath string
	StateDir       string
	PassStateDir   bool
	HomeDir        string
	XDGConfigHome  string
	UserID         string
	Runner         RunFunc
	Stderr         io.Writer
}

// InstallResult describes the installed autostart artifacts and activation state.
type InstallResult struct {
	GOOS          string
	ConfigPath    string
	StateDir      string
	ArtifactPaths []string
	Activated     bool
	Warnings      []string
}

// UninstallResult describes removed autostart artifacts.
type UninstallResult struct {
	GOOS         string
	RemovedPaths []string
	Warnings     []string
}

type resolvedOptions struct {
	goos          string
	configPath    string
	exePath       string
	stateDir      string
	passStateDir  bool
	homeDir       string
	xdgConfigHome string
	userID        string
	runner        RunFunc
	stderr        io.Writer
}

// Install validates the config, secures local paths with owner-only permissions,
// generates OS-native user autostart artifacts, and registers autostart without admin privileges.
func Install(ctx context.Context, opts Options) (*InstallResult, error) {
	if strings.TrimSpace(opts.ConfigPath) == "" {
		return nil, errors.New("--config is required")
	}

	absConfig, err := filepath.Abs(opts.ConfigPath)
	if err != nil {
		return nil, fmt.Errorf("resolve config path: %w", err)
	}
	info, err := os.Stat(absConfig)
	if err != nil {
		return nil, fmt.Errorf("stat config: %w", err)
	}
	if info.IsDir() {
		return nil, fmt.Errorf("config path is a directory: %s", absConfig)
	}
	if _, err := config.LoadFile(absConfig); err != nil {
		return nil, err
	}

	r, err := resolveCommon(opts)
	if err != nil {
		return nil, err
	}
	r.configPath = absConfig

	if r.exePath == "" {
		exe, err := os.Executable()
		if err != nil {
			return nil, fmt.Errorf("resolve executable path: %w", err)
		}
		absExe, err := filepath.Abs(exe)
		if err != nil {
			return nil, fmt.Errorf("resolve absolute executable path: %w", err)
		}
		r.exePath = absExe
	} else if r.goos == runtime.GOOS {
		absExe, err := filepath.Abs(r.exePath)
		if err != nil {
			return nil, fmt.Errorf("resolve absolute executable path: %w", err)
		}
		r.exePath = absExe
	}

	if err := fssec.EnsureOwnerOnlyDir(r.stateDir); err != nil {
		return nil, err
	}
	if err := fssec.EnsureOwnerOnlyFile(r.configPath); err != nil {
		return nil, err
	}

	switch r.goos {
	case "linux":
		return installLinux(ctx, r)
	case "darwin":
		return installDarwin(ctx, r)
	case "windows":
		return installWindows(ctx, r)
	default:
		return nil, fmt.Errorf("unsupported operating system %q for autostart", r.goos)
	}
}

// Uninstall disables and removes the user-level autostart registration and local artifacts.
func Uninstall(ctx context.Context, opts Options) (*UninstallResult, error) {
	r, err := resolveCommon(opts)
	if err != nil {
		return nil, err
	}

	switch r.goos {
	case "linux":
		return uninstallLinux(ctx, r)
	case "darwin":
		return uninstallDarwin(ctx, r)
	case "windows":
		return uninstallWindows(ctx, r)
	default:
		return nil, fmt.Errorf("unsupported operating system %q for autostart", r.goos)
	}
}

func resolveCommon(opts Options) (resolvedOptions, error) {
	goos := opts.GOOS
	if goos == "" {
		goos = runtime.GOOS
	}

	homeDir := opts.HomeDir
	xdgConfigHome := opts.XDGConfigHome
	if homeDir == "" {
		var err error
		homeDir, err = os.UserHomeDir()
		if err != nil {
			return resolvedOptions{}, fmt.Errorf("resolve user home dir: %w", err)
		}
		if xdgConfigHome == "" {
			xdgConfigHome = os.Getenv("XDG_CONFIG_HOME")
		}
	}

	stateDir := opts.StateDir
	if stateDir == "" {
		var err error
		stateDir, err = daemon.DefaultStateDir()
		if err != nil {
			return resolvedOptions{}, err
		}
	}
	absStateDir, err := filepath.Abs(stateDir)
	if err != nil {
		return resolvedOptions{}, fmt.Errorf("resolve state dir: %w", err)
	}

	userID := opts.UserID
	if userID == "" {
		switch goos {
		case "windows":
			u, err := user.Current()
			if err != nil {
				return resolvedOptions{}, fmt.Errorf("resolve current user: %w", err)
			}
			userID = u.Uid
			if userID == "" {
				userID = u.Username
			}
		case "darwin":
			userID = strconv.Itoa(os.Getuid())
		}
	}

	runner := opts.Runner
	if runner == nil {
		runner = defaultRunFunc
	}

	stderr := opts.Stderr
	if stderr == nil {
		stderr = os.Stderr
	}

	return resolvedOptions{
		goos:          goos,
		exePath:       opts.ExecutablePath,
		stateDir:      absStateDir,
		passStateDir:  opts.PassStateDir,
		homeDir:       homeDir,
		xdgConfigHome: xdgConfigHome,
		userID:        userID,
		runner:        runner,
		stderr:        stderr,
	}, nil
}

func defaultRunFunc(ctx context.Context, name string, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	configureCmd(cmd)
	return cmd.CombinedOutput()
}

func addWarning(warnings *[]string, stderr io.Writer, msg string) {
	*warnings = append(*warnings, msg)
	if stderr != nil {
		_, _ = fmt.Fprintf(stderr, "warning: %s\n", msg)
	}
}

func removeFileIfExists(path string, removed *[]string) error {
	err := os.Remove(path)
	if err == nil {
		*removed = append(*removed, path)
		return nil
	}
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return fmt.Errorf("remove %s: %w", path, err)
}
