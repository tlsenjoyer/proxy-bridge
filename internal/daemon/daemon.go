package daemon

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/tlsenjoyer/proxy-bridge/internal/config"
	"github.com/tlsenjoyer/proxy-bridge/internal/mihomo"
	"github.com/tlsenjoyer/proxy-bridge/internal/sub"
)

// RunOptions configures a proxy-bridge daemon run.
type RunOptions struct {
	ConfigPath string
	StateDir   string
	MihomoBin  string
	LogOut     io.Writer
}

// DefaultStateDir returns a machine-local, non-synced directory for local runtime state.
func DefaultStateDir() (string, error) {
	base, err := os.UserCacheDir()
	if err != nil {
		return "", fmt.Errorf("resolve user cache dir: %w", err)
	}
	return filepath.Join(base, "proxy-bridge"), nil
}

// Run validates config, fetches subscription, launches proxy-bridge-mihomo, and supervises it until ctx cancels or child exits.
func Run(ctx context.Context, opts RunOptions) error {
	logOut := opts.LogOut
	if logOut == nil {
		logOut = os.Stderr
	}

	cfg, err := config.LoadFile(opts.ConfigPath)
	if err != nil {
		return err
	}

	stateDir := opts.StateDir
	if stateDir == "" {
		stateDir, err = DefaultStateDir()
		if err != nil {
			return err
		}
	}
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		return fmt.Errorf("create state dir: %w", err)
	}
	eventLogger, err := OpenEventLogger(stateDir)
	if err != nil {
		return err
	}
	defer func() { _ = eventLogger.Close() }()

	mihomoBin, err := mihomo.FindBinary(opts.MihomoBin)
	if err != nil {
		return err
	}

	subClient := &http.Client{Timeout: 30 * time.Second}
	parsedSub, err := sub.Fetch(ctx, subClient, cfg.Subscription.URL)
	if err != nil {
		return err
	}

	bridges, missing := sub.SelectBridges(parsedSub, cfg.Bridges)
	for _, name := range missing {
		fmt.Fprintf(logOut, "warning: configured bridge %q not found in subscription\n", name)
	}

	ctrlAddr, secret, err := mihomo.ReserveController()
	if err != nil {
		return err
	}
	probeCfg, err := mihomo.ReserveProbe()
	if err != nil {
		return err
	}
	mihomoYAML, err := mihomo.BuildConfig(cfg, bridges, ctrlAddr, secret, probeCfg)
	if err != nil {
		return err
	}

	listenAddrs := make([]string, 0, len(cfg.Slots)+1)
	for _, s := range cfg.Slots {
		listenAddrs = append(listenAddrs, fmt.Sprintf("127.0.0.1:%d", s.Port))
	}
	listenAddrs = append(listenAddrs, fmt.Sprintf("127.0.0.1:%d", probeCfg.Port))

	mihomoWorkDir := filepath.Join(stateDir, "mihomo")
	proc, err := mihomo.Start(ctx, mihomo.StartOptions{
		BinaryPath:     mihomoBin,
		WorkDir:        mihomoWorkDir,
		ConfigYAML:     mihomoYAML,
		ControllerAddr: ctrlAddr,
		Secret:         secret,
		ListenAddrs:    listenAddrs,
		ReadyTimeout:   15 * time.Second,
	})
	if err != nil {
		return err
	}

	gateCtx, cancelGates := context.WithCancel(ctx)
	defer cancelGates()
	gateCtrl := NewGateController(proc, probeCfg, cfg, eventLogger, logOut)
	gateCtrl.Start(gateCtx)

	fmt.Fprintf(logOut, "proxy-bridge ready: %d slot(s), %d bridge(s)\n", len(cfg.Slots), len(bridges))

	select {
	case <-ctx.Done():
		cancelGates()
		gateCtrl.Wait()
		_ = proc.Stop(5 * time.Second)
		return nil
	case waitErr, ok := <-proc.Done():
		cancelGates()
		gateCtrl.Wait()
		if !ok || waitErr == nil {
			return fmt.Errorf("%s exited unexpectedly: %s", mihomo.BinaryName(), proc.Output())
		}
		return fmt.Errorf("%s crashed (%v): %s", mihomo.BinaryName(), waitErr, proc.Output())
	}
}
