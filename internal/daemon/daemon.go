package daemon

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"

	"github.com/tlsenjoyer/proxy-bridge/internal/config"
	"github.com/tlsenjoyer/proxy-bridge/internal/mihomo"
	"github.com/tlsenjoyer/proxy-bridge/internal/redact"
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

type runtimeInstance struct {
	cfg            *config.Config
	missingBridges []string
	proc           *mihomo.Process
	gateCtrl       *GateController
	cancelGates    context.CancelFunc

	intentionalStop atomic.Bool
}

type supervisor struct {
	rootCtx     context.Context
	configPath  string
	stateDir    string
	mihomoBin   string
	logOut      io.Writer
	eventLogger *EventLogger
	redactor    *redact.Redactor
	crashCh     chan error

	mu      sync.Mutex
	current *runtimeInstance
}

// Run validates config, fetches subscription, launches proxy-bridge-mihomo, and supervises it until ctx cancels or child exits.
func Run(ctx context.Context, opts RunOptions) error {
	rawLogOut := opts.LogOut
	if rawLogOut == nil {
		rawLogOut = os.Stderr
	}

	redactor := redact.New()
	if rawCfg, readErr := os.ReadFile(opts.ConfigPath); readErr == nil {
		redactor.AddFromRawYAML(rawCfg)
	}
	logOut := redact.NewWriter(rawLogOut, redactor)

	err := runSupervised(ctx, opts, logOut, redactor)
	return redactor.Error(err)
}

func runSupervised(ctx context.Context, opts RunOptions, logOut io.Writer, redactor *redact.Redactor) error {
	stateDir := opts.StateDir
	if stateDir == "" {
		var err error
		stateDir, err = DefaultStateDir()
		if err != nil {
			return err
		}
	}
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		return fmt.Errorf("create state dir: %w", err)
	}

	eventLogger, err := OpenEventLogger(stateDir, redactor)
	if err != nil {
		return err
	}
	defer func() { _ = eventLogger.Close() }()

	mihomoBin, err := mihomo.FindBinary(opts.MihomoBin)
	if err != nil {
		return err
	}

	sup := &supervisor{
		rootCtx:     ctx,
		configPath:  opts.ConfigPath,
		stateDir:    stateDir,
		mihomoBin:   mihomoBin,
		logOut:      logOut,
		eventLogger: eventLogger,
		redactor:    redactor,
		crashCh:     make(chan error, 1),
	}

	if err := sup.startInitial(ctx); err != nil {
		_ = eventLogger.LogSystemEvent("startup_error", err.Error())
		return err
	}
	defer sup.stopCurrent()

	ctrlToken, err := generateBearerToken()
	if err != nil {
		return err
	}
	redactor.AddSecret(ctrlToken)

	ctrlAddr, ctrlSrv, err := startControlServer(ctrlToken, sup.handleStatus, sup.handleRestart)
	if err != nil {
		return err
	}
	defer func() {
		shutCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = ctrlSrv.Shutdown(shutCtx)
	}()

	ctrlPath, err := writeControlFile(stateDir, ControlInfo{
		Addr:  ctrlAddr,
		Token: ctrlToken,
		PID:   os.Getpid(),
	})
	if err != nil {
		return err
	}
	defer func() {
		_ = os.Remove(ctrlPath)
	}()

	select {
	case <-ctx.Done():
		return nil
	case crashErr := <-sup.crashCh:
		_ = eventLogger.LogSystemEvent("mihomo_exit", crashErr.Error())
		return crashErr
	}
}

func (s *supervisor) startInitial(ctx context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	inst, err := s.bootInstance(ctx)
	if err != nil {
		return err
	}
	s.current = inst
	return nil
}

func (s *supervisor) stopCurrent() {
	s.mu.Lock()
	inst := s.current
	s.current = nil
	s.mu.Unlock()
	if inst != nil {
		stopRuntimeInstance(inst)
	}
}

func (s *supervisor) handleStatus(ctx context.Context) (*StatusSnapshot, error) {
	s.mu.Lock()
	inst := s.current
	s.mu.Unlock()

	if inst == nil {
		return nil, errors.New("service is restarting or shutting down")
	}
	return buildStatus(ctx, inst.cfg, inst.missingBridges, inst.proc, inst.gateCtrl, s.redactor)
}

func (s *supervisor) handleRestart(reqCtx context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.rootCtx.Err() != nil {
		return errors.New("service is shutting down")
	}

	bootCtx, cancelBoot := context.WithCancel(s.rootCtx)
	defer cancelBoot()
	go func() {
		select {
		case <-reqCtx.Done():
			cancelBoot()
		case <-bootCtx.Done():
		}
	}()

	cfg, parsedSub, err := s.prepareInputs(bootCtx)
	if err != nil {
		_ = s.eventLogger.LogSystemEvent("restart_error", err.Error())
		return s.redactor.Error(err)
	}

	_ = s.eventLogger.LogSystemEvent("service_restarting", "restart requested via control API")

	// Stop existing child after inputs validate so slot ports are released before spawning the new proxy-bridge-mihomo.
	if s.current != nil {
		stopRuntimeInstance(s.current)
		s.current = nil
	}

	inst, err := s.startInstance(bootCtx, cfg, parsedSub)
	if err != nil {
		_ = s.eventLogger.LogSystemEvent("restart_error", err.Error())
		return s.redactor.Error(err)
	}
	s.current = inst

	// Wait briefly for initial country checks to settle so slots are ready when restart returns.
	waitCtx, cancelWait := context.WithTimeout(reqCtx, 10*time.Second)
	defer cancelWait()
	_ = inst.gateCtrl.WaitInitial(waitCtx)

	_ = s.eventLogger.LogSystemEvent("service_restarted", "service restarted and ready")
	return nil
}

func (s *supervisor) bootInstance(ctx context.Context) (*runtimeInstance, error) {
	cfg, parsedSub, err := s.prepareInputs(ctx)
	if err != nil {
		return nil, err
	}
	return s.startInstance(ctx, cfg, parsedSub)
}

func (s *supervisor) prepareInputs(ctx context.Context) (*config.Config, *sub.Subscription, error) {
	if rawCfg, readErr := os.ReadFile(s.configPath); readErr == nil {
		s.redactor.AddFromRawYAML(rawCfg)
	}
	cfg, err := config.LoadFile(s.configPath)
	if err != nil {
		return nil, nil, s.redactor.Error(err)
	}
	registerConfigSecrets(s.redactor, cfg)

	subClient := &http.Client{Timeout: 30 * time.Second}
	parsedSub, err := sub.Fetch(ctx, subClient, cfg.Subscription.URL)
	if err != nil {
		return nil, nil, s.redactor.Error(err)
	}
	registerSubscriptionSecrets(s.redactor, parsedSub)
	return cfg, parsedSub, nil
}

func (s *supervisor) startInstance(ctx context.Context, cfg *config.Config, parsedSub *sub.Subscription) (*runtimeInstance, error) {

	bridges, missing := sub.SelectBridges(parsedSub, cfg.Bridges)
	for _, name := range missing {
		msg := fmt.Sprintf("configured bridge %q not found in subscription", name)
		fmt.Fprintf(s.logOut, "warning: %s\n", msg)
		_ = s.eventLogger.LogSystemEvent("bridge_missing", msg)
	}

	ctrlAddr, secret, err := mihomo.ReserveController()
	if err != nil {
		return nil, err
	}
	s.redactor.AddSecret(secret)

	probeCfg, err := mihomo.ReserveProbe()
	if err != nil {
		return nil, err
	}
	s.redactor.AddSecret(probeCfg.Secret)

	mihomoYAML, err := mihomo.BuildConfig(cfg, bridges, ctrlAddr, secret, probeCfg)
	if err != nil {
		return nil, s.redactor.Error(err)
	}

	listenAddrs := make([]string, 0, len(cfg.Slots)+1)
	for _, sl := range cfg.Slots {
		listenAddrs = append(listenAddrs, fmt.Sprintf("127.0.0.1:%d", sl.Port))
	}
	listenAddrs = append(listenAddrs, fmt.Sprintf("127.0.0.1:%d", probeCfg.Port))

	mihomoWorkDir := filepath.Join(s.stateDir, "mihomo")
	proc, err := mihomo.Start(ctx, mihomo.StartOptions{
		BinaryPath:     s.mihomoBin,
		WorkDir:        mihomoWorkDir,
		ConfigYAML:     mihomoYAML,
		ControllerAddr: ctrlAddr,
		Secret:         secret,
		ListenAddrs:    listenAddrs,
		ReadyTimeout:   15 * time.Second,
	})
	if err != nil {
		return nil, s.redactor.Error(err)
	}

	gateCtx, cancelGates := context.WithCancel(s.rootCtx)
	gateCtrl := NewGateController(proc, probeCfg, cfg, s.eventLogger, s.logOut, s.redactor)
	gateCtrl.Start(gateCtx)

	inst := &runtimeInstance{
		cfg:            cfg,
		missingBridges: missing,
		proc:           proc,
		gateCtrl:       gateCtrl,
		cancelGates:    cancelGates,
	}

	go func() {
		waitErr, ok := <-proc.Done()
		if inst.intentionalStop.Load() || s.rootCtx.Err() != nil {
			return
		}
		var crashErr error
		if !ok || waitErr == nil {
			crashErr = fmt.Errorf("%s exited unexpectedly: %s", mihomo.BinaryName(), s.redactor.String(proc.Output()))
		} else {
			crashErr = fmt.Errorf("%s crashed (%v): %s", mihomo.BinaryName(), waitErr, s.redactor.String(proc.Output()))
		}
		select {
		case s.crashCh <- crashErr:
		default:
		}
	}()

	fmt.Fprintf(s.logOut, "proxy-bridge ready: %d slot(s), %d bridge(s)\n", len(cfg.Slots), len(bridges))
	return inst, nil
}

func stopRuntimeInstance(inst *runtimeInstance) {
	if inst == nil {
		return
	}
	inst.intentionalStop.Store(true)
	if inst.cancelGates != nil {
		inst.cancelGates()
	}
	if inst.gateCtrl != nil {
		inst.gateCtrl.Wait()
	}
	if inst.proc != nil {
		_ = inst.proc.Stop(5 * time.Second)
	}
}

func registerConfigSecrets(r *redact.Redactor, cfg *config.Config) {
	if r == nil || cfg == nil {
		return
	}
	r.AddURL(cfg.Subscription.URL)
	for _, sl := range cfg.Slots {
		r.AddEgress(sl.Egress)
		r.AddCredential(sl.ParsedEgress.Username, sl.ParsedEgress.Password)
	}
}

func registerSubscriptionSecrets(r *redact.Redactor, s *sub.Subscription) {
	if r == nil || s == nil {
		return
	}
	for _, node := range s.Proxies {
		for _, key := range []string{"username", "password", "uuid", "token", "psk"} {
			if v, ok := node[key].(string); ok {
				r.AddCredential(v)
			}
		}
	}
}
