package daemon

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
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
	parsedSub      *sub.Subscription
	probeCfg       mihomo.ProbeConfig
	missingBridges []string
	subWarning     string
	configWarning  string
	proc           *mihomo.Process
	gateCtrl       *GateController
	cancelGates    context.CancelFunc

	intentionalStop atomic.Bool
}

type supervisor struct {
	rootCtx         context.Context
	configPath      string
	stateDir        string
	mihomoBin       string
	logOut          io.Writer
	eventLogger     *EventLogger
	redactor        *redact.Redactor
	crashCh         chan error
	resetSubTimerCh chan time.Duration

	opMu              sync.Mutex
	lastConfigHash    [32]byte
	hasConfigHash     bool
	lastBadConfigHash [32]byte
	hasBadConfigHash  bool

	stateMu sync.RWMutex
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
		rootCtx:         ctx,
		configPath:      opts.ConfigPath,
		stateDir:        stateDir,
		mihomoBin:       mihomoBin,
		logOut:          logOut,
		eventLogger:     eventLogger,
		redactor:        redactor,
		crashCh:         make(chan error, 1),
		resetSubTimerCh: make(chan time.Duration, 1),
	}

	if err := sup.startInitial(ctx); err != nil {
		_ = eventLogger.LogSystemEvent("startup_error", err.Error())
		return err
	}
	defer sup.stopCurrent()

	subCtx, cancelSub := context.WithCancel(ctx)
	var subWG sync.WaitGroup
	subWG.Add(1)
	go sup.runSubscriptionLoop(subCtx, sup.currentRefreshInterval(), &subWG)
	defer func() {
		cancelSub()
		subWG.Wait()
	}()

	watchCtx, cancelWatch := context.WithCancel(ctx)
	var watchWG sync.WaitGroup
	watchReady := make(chan struct{})
	watchWG.Add(1)
	go func() {
		defer watchWG.Done()
		if werr := watchConfigDir(watchCtx, opts.ConfigPath, defaultWatchDebounce, watchReady, sup.handleConfigChanged); werr != nil && ctx.Err() == nil {
			cleanErr := redactor.Error(werr)
			fmt.Fprintf(logOut, "warning: config watcher stopped: %v\n", cleanErr)
			_ = eventLogger.LogSystemEvent("config_watcher_error", cleanErr.Error())
		}
	}()
	select {
	case <-watchReady:
	case <-ctx.Done():
	case <-time.After(2 * time.Second):
	}
	defer func() {
		cancelWatch()
		watchWG.Wait()
	}()

	ctrlToken, err := generateBearerToken()
	if err != nil {
		return err
	}
	redactor.AddSecret(ctrlToken)

	ctrlAddr, ctrlSrv, err := startControlServer(ctrlToken, sup.handleStatus, sup.handleRestart, sup.handleUpdateSubscription)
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
	s.opMu.Lock()
	defer s.opMu.Unlock()
	inst, err := s.bootInstance(ctx)
	if err != nil {
		return err
	}
	s.stateMu.Lock()
	s.current = inst
	s.stateMu.Unlock()
	return nil
}

func (s *supervisor) stopCurrent() {
	s.opMu.Lock()
	defer s.opMu.Unlock()
	s.stateMu.Lock()
	inst := s.current
	s.current = nil
	s.stateMu.Unlock()
	if inst != nil {
		stopRuntimeInstance(inst)
	}
}

func (s *supervisor) currentRefreshInterval() time.Duration {
	s.stateMu.RLock()
	defer s.stateMu.RUnlock()
	if s.current != nil && s.current.cfg != nil && s.current.cfg.Subscription.RefreshInterval > 0 {
		return s.current.cfg.Subscription.RefreshInterval
	}
	return config.DefaultSubRefreshInterval
}

func (s *supervisor) handleStatus(ctx context.Context) (*StatusSnapshot, error) {
	s.stateMu.RLock()
	inst := s.current
	var cfg *config.Config
	var missing []string
	var subWarn string
	var cfgWarn string
	if inst != nil {
		cfg = inst.cfg
		missing = slices.Clone(inst.missingBridges)
		subWarn = inst.subWarning
		cfgWarn = inst.configWarning
	}
	s.stateMu.RUnlock()

	if inst == nil || cfg == nil {
		return nil, errors.New("service is restarting or shutting down")
	}
	return buildStatus(ctx, cfg, missing, subWarn, cfgWarn, inst.proc, inst.gateCtrl, s.redactor)
}

func (s *supervisor) handleRestart(reqCtx context.Context) error {
	s.opMu.Lock()
	defer s.opMu.Unlock()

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

	in, err := s.prepareInputs(bootCtx)
	if err != nil {
		_ = s.eventLogger.LogSystemEvent("restart_error", err.Error())
		return s.redactor.Error(err)
	}

	_ = s.eventLogger.LogSystemEvent("service_restarting", "restart requested via control API")

	// Stop existing child after inputs validate so slot ports are released before spawning the new proxy-bridge-mihomo.
	s.stateMu.Lock()
	prev := s.current
	s.current = nil
	s.stateMu.Unlock()
	if prev != nil {
		stopRuntimeInstance(prev)
	}

	inst, err := s.startInstance(bootCtx, in)
	if err != nil {
		_ = s.eventLogger.LogSystemEvent("restart_error", err.Error())
		return s.redactor.Error(err)
	}
	s.lastConfigHash = in.rawHash
	s.hasConfigHash = true
	s.hasBadConfigHash = false
	s.stateMu.Lock()
	s.current = inst
	s.stateMu.Unlock()

	select {
	case <-s.resetSubTimerCh:
	default:
	}
	select {
	case s.resetSubTimerCh <- inst.cfg.Subscription.RefreshInterval:
	default:
	}

	// Wait briefly for initial country checks to settle so slots are ready when restart returns.
	waitCtx, cancelWait := context.WithTimeout(reqCtx, 10*time.Second)
	defer cancelWait()
	_ = inst.gateCtrl.WaitInitial(waitCtx)

	_ = s.eventLogger.LogSystemEvent("service_restarted", "service restarted and ready")
	return nil
}

func (s *supervisor) handleUpdateSubscription(ctx context.Context) (*SubscriptionUpdateResult, error) {
	return s.refreshSubscription(ctx, "manual")
}

func (s *supervisor) runSubscriptionLoop(ctx context.Context, interval time.Duration, wg *sync.WaitGroup) {
	defer wg.Done()
	if interval <= 0 {
		interval = config.DefaultSubRefreshInterval
	}
	timer := time.NewTimer(interval)
	defer timer.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case newInterval := <-s.resetSubTimerCh:
			if newInterval > 0 {
				interval = newInterval
			}
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
			timer.Reset(interval)
		case <-timer.C:
			_, _ = s.refreshSubscription(ctx, "timer")
			timer.Reset(interval)
		}
	}
}

func (s *supervisor) refreshSubscription(reqCtx context.Context, source string) (*SubscriptionUpdateResult, error) {
	s.opMu.Lock()
	defer s.opMu.Unlock()

	if s.rootCtx.Err() != nil {
		return nil, errors.New("service is shutting down")
	}

	s.stateMu.RLock()
	inst := s.current
	var cfg *config.Config
	if inst != nil {
		cfg = inst.cfg
	}
	s.stateMu.RUnlock()
	if inst == nil || cfg == nil {
		return nil, errors.New("service is restarting or shutting down")
	}

	fetchCtx, cancelFetch := context.WithTimeout(s.rootCtx, 30*time.Second)
	defer cancelFetch()
	go func() {
		select {
		case <-reqCtx.Done():
			cancelFetch()
		case <-fetchCtx.Done():
		}
	}()

	subClient := &http.Client{Timeout: 30 * time.Second}
	parsedSub, err := sub.Fetch(fetchCtx, subClient, cfg.Subscription.URL)
	if err != nil {
		cleanErr := s.redactor.Error(err)
		warnMsg := fmt.Sprintf("subscription refresh failed (%s); keeping cached copy", cleanErr.Error())
		fmt.Fprintf(s.logOut, "warning: %s\n", warnMsg)
		_ = s.eventLogger.LogSystemEvent("subscription_refresh_error", warnMsg)
		s.setSubWarning(inst, warnMsg)
		return nil, errors.New(warnMsg)
	}
	registerSubscriptionSecrets(s.redactor, parsedSub)

	bridges, missing := sub.SelectBridges(parsedSub, cfg.Bridges)
	mihomoYAML, err := mihomo.BuildConfig(cfg, bridges, inst.proc.ControllerAddr(), inst.proc.Secret(), inst.probeCfg)
	if err != nil {
		cleanErr := s.redactor.Error(err)
		warnMsg := fmt.Sprintf("subscription reload build failed (%s); keeping cached copy", cleanErr.Error())
		fmt.Fprintf(s.logOut, "warning: %s\n", warnMsg)
		_ = s.eventLogger.LogSystemEvent("subscription_reload_error", warnMsg)
		s.setSubWarning(inst, warnMsg)
		return nil, errors.New(warnMsg)
	}

	if err := inst.proc.ReloadConfig(fetchCtx, mihomoYAML); err != nil {
		cleanErr := s.redactor.Error(err)
		warnMsg := fmt.Sprintf("subscription reload failed (%s); keeping cached copy", cleanErr.Error())
		fmt.Fprintf(s.logOut, "warning: %s\n", warnMsg)
		_ = s.eventLogger.LogSystemEvent("subscription_reload_error", warnMsg)
		s.setSubWarning(inst, warnMsg)
		return nil, errors.New(warnMsg)
	}

	if err := sub.SaveFile(subCachePath(s.stateDir), parsedSub); err != nil {
		fmt.Fprintf(s.logOut, "warning: save subscription cache failed: %v\n", err)
		_ = s.eventLogger.LogSystemEvent("subscription_cache_error", err.Error())
	}

	warnings := make([]string, 0, len(missing))
	for _, name := range missing {
		msg := fmt.Sprintf("configured bridge %q not found in subscription", name)
		fmt.Fprintf(s.logOut, "warning: %s\n", msg)
		_ = s.eventLogger.LogSystemEvent("bridge_missing", msg)
		warnings = append(warnings, s.redactor.String(msg))
	}

	s.stateMu.Lock()
	if s.current == inst {
		inst.parsedSub = parsedSub
		inst.missingBridges = slices.Clone(missing)
		inst.subWarning = ""
	}
	s.stateMu.Unlock()

	msg := fmt.Sprintf("subscription updated (%s): %d active bridge(s), %d missing bridge(s)", source, len(bridges), len(missing))
	fmt.Fprintln(s.logOut, msg)
	_ = s.eventLogger.LogSystemEvent("subscription_updated", msg)

	return &SubscriptionUpdateResult{
		Status:         "updated",
		Bridges:        len(bridges),
		MissingBridges: slices.Clone(missing),
		Warnings:       warnings,
	}, nil
}

func (s *supervisor) setSubWarning(inst *runtimeInstance, warnMsg string) {
	s.stateMu.Lock()
	defer s.stateMu.Unlock()
	if s.current == inst {
		inst.subWarning = warnMsg
	}
}

func (s *supervisor) setConfigWarning(inst *runtimeInstance, warnMsg string) {
	s.stateMu.Lock()
	defer s.stateMu.Unlock()
	if s.current == inst {
		inst.configWarning = warnMsg
	}
}

func (s *supervisor) handleConfigChanged() {
	if s.rootCtx.Err() != nil {
		return
	}
	_ = s.reloadConfigFromDisk(s.rootCtx)
}

func (s *supervisor) reloadConfigFromDisk(ctx context.Context) error {
	s.opMu.Lock()
	defer s.opMu.Unlock()

	if s.rootCtx.Err() != nil {
		return errors.New("service is shutting down")
	}

	s.stateMu.RLock()
	inst := s.current
	var oldCfg *config.Config
	var prevSub *sub.Subscription
	var subWarn string
	var curCfgWarn string
	if inst != nil {
		oldCfg = inst.cfg
		prevSub = inst.parsedSub
		subWarn = inst.subWarning
		curCfgWarn = inst.configWarning
	}
	s.stateMu.RUnlock()
	if inst == nil || oldCfg == nil {
		return errors.New("service is restarting or shutting down")
	}

	rawCfg, readErr := readStableFile(s.configPath)
	if readErr != nil {
		cleanErr := s.redactor.Error(readErr)
		warnMsg := fmt.Sprintf("config reload failed (%s); keeping previous configuration", cleanErr.Error())
		fmt.Fprintf(s.logOut, "warning: %s\n", warnMsg)
		_ = s.eventLogger.LogSystemEvent("config_reload_error", warnMsg)
		s.setConfigWarning(inst, warnMsg)
		return cleanErr
	}

	sum := sha256.Sum256(rawCfg)
	if s.hasConfigHash && sum == s.lastConfigHash && curCfgWarn == "" {
		return nil
	}
	if s.hasBadConfigHash && sum == s.lastBadConfigHash && curCfgWarn != "" {
		return nil
	}

	// Register raw YAML secrets BEFORE parsing/validating so syntax or validation errors never leak credentials or URLs.
	s.redactor.AddFromRawYAML(rawCfg)

	newCfg, err := config.Parse(rawCfg)
	if err != nil {
		cleanErr := s.redactor.Error(err)
		warnMsg := fmt.Sprintf("config reload failed (%s); keeping previous configuration", cleanErr.Error())
		fmt.Fprintf(s.logOut, "warning: %s\n", warnMsg)
		_ = s.eventLogger.LogSystemEvent("config_reload_error", warnMsg)
		s.setConfigWarning(inst, warnMsg)
		s.lastBadConfigHash = sum
		s.hasBadConfigHash = true
		return cleanErr
	}
	registerConfigSecrets(s.redactor, newCfg)

	diff := diffSlots(oldCfg.Slots, newCfg.Slots)
	stopNames := make([]string, 0, len(diff.Modified)+len(diff.Removed))
	stopNames = append(stopNames, diff.ModifiedNames()...)
	stopNames = append(stopNames, diff.RemovedNames()...)

	// Stop old check goroutines and pre-lock modified/removed slots BEFORE reloading Mihomo
	// so no stale geo check can unlock a changed route and unchanged slots stay undisturbed.
	inst.gateCtrl.StopSlots(stopNames)
	ctrlCtx, cancelCtrl := context.WithTimeout(ctx, 10*time.Second)
	for _, name := range stopNames {
		if lockErr := inst.proc.SetSlotGate(ctrlCtx, name, false); lockErr != nil && ctx.Err() == nil {
			fmt.Fprintf(s.logOut, "warning: pre-lock slot %q failed during reload: %v\n", name, s.redactor.Error(lockErr))
		}
		if closeErr := inst.proc.CloseSlotConnections(ctrlCtx, name); closeErr != nil && ctx.Err() == nil {
			fmt.Fprintf(s.logOut, "warning: close connections for slot %q failed during reload: %v\n", name, s.redactor.Error(closeErr))
		}
	}
	cancelCtrl()
	inst.gateCtrl.MarkSlotsChecking(diff.Modified)

	parsedSub := prevSub
	fromRemote := false
	if newCfg.Subscription.URL != oldCfg.Subscription.URL {
		fetchCtx, cancelFetch := context.WithTimeout(ctx, 20*time.Second)
		subClient := &http.Client{Timeout: 20 * time.Second}
		fetchedSub, fetchErr := sub.Fetch(fetchCtx, subClient, newCfg.Subscription.URL)
		cancelFetch()
		if fetchErr != nil {
			cleanErr := s.redactor.Error(fetchErr)
			subWarn = fmt.Sprintf("subscription fetch failed (%s); keeping previous subscription", cleanErr.Error())
			fmt.Fprintf(s.logOut, "warning: %s\n", subWarn)
			_ = s.eventLogger.LogSystemEvent("subscription_fetch_error", subWarn)
			if parsedSub == nil {
				if cachedSub, cacheErr := sub.LoadFile(subCachePath(s.stateDir)); cacheErr == nil {
					parsedSub = cachedSub
					registerSubscriptionSecrets(s.redactor, parsedSub)
				}
			}
		} else {
			parsedSub = fetchedSub
			registerSubscriptionSecrets(s.redactor, parsedSub)
			subWarn = ""
			fromRemote = true
		}
	}
	if parsedSub == nil {
		parsedSub = &sub.Subscription{}
	}

	bridges, missing := sub.SelectBridges(parsedSub, newCfg.Bridges)
	mihomoYAML, err := mihomo.BuildConfig(newCfg, bridges, inst.proc.ControllerAddr(), inst.proc.Secret(), inst.probeCfg)
	if err != nil {
		cleanErr := s.redactor.Error(err)
		warnMsg := fmt.Sprintf("config reload build failed (%s); keeping previous configuration", cleanErr.Error())
		fmt.Fprintf(s.logOut, "warning: %s\n", warnMsg)
		_ = s.eventLogger.LogSystemEvent("config_reload_error", warnMsg)
		s.setConfigWarning(inst, warnMsg)
		s.recoverAbortedSlotChecks(oldCfg, diff, inst)
		return cleanErr
	}

	reloadCtx, cancelReload := context.WithTimeout(ctx, 15*time.Second)
	err = inst.proc.ReloadConfig(reloadCtx, mihomoYAML)
	cancelReload()
	if err != nil {
		cleanErr := s.redactor.Error(err)
		warnMsg := fmt.Sprintf("config reload apply failed (%s); keeping previous configuration", cleanErr.Error())
		fmt.Fprintf(s.logOut, "warning: %s\n", warnMsg)
		_ = s.eventLogger.LogSystemEvent("config_reload_error", warnMsg)
		s.setConfigWarning(inst, warnMsg)
		s.recoverAbortedSlotChecks(oldCfg, diff, inst)
		return cleanErr
	}

	if fromRemote {
		if saveErr := sub.SaveFile(subCachePath(s.stateDir), parsedSub); saveErr != nil {
			fmt.Fprintf(s.logOut, "warning: save subscription cache failed: %v\n", s.redactor.Error(saveErr))
			_ = s.eventLogger.LogSystemEvent("subscription_cache_error", s.redactor.String(saveErr.Error()))
		}
	}

	for _, name := range missing {
		msg := fmt.Sprintf("configured bridge %q not found in subscription", name)
		fmt.Fprintf(s.logOut, "warning: %s\n", msg)
		_ = s.eventLogger.LogSystemEvent("bridge_missing", msg)
	}

	inst.gateCtrl.ApplyReload(newCfg, diff)

	s.stateMu.Lock()
	if s.current == inst {
		inst.cfg = newCfg
		inst.parsedSub = parsedSub
		inst.missingBridges = slices.Clone(missing)
		inst.subWarning = subWarn
		inst.configWarning = ""
	}
	s.stateMu.Unlock()

	s.lastConfigHash = sum
	s.hasConfigHash = true
	s.hasBadConfigHash = false

	if newCfg.Subscription.RefreshInterval != oldCfg.Subscription.RefreshInterval {
		select {
		case <-s.resetSubTimerCh:
		default:
		}
		select {
		case s.resetSubTimerCh <- newCfg.Subscription.RefreshInterval:
		default:
		}
	}

	msg := fmt.Sprintf("config reloaded: %d slot(s), %d bridge(s) (unchanged=%d, modified=%d, added=%d, removed=%d)",
		len(newCfg.Slots), len(bridges), len(diff.Unchanged), len(diff.Modified), len(diff.Added), len(diff.Removed))
	fmt.Fprintln(s.logOut, msg)
	_ = s.eventLogger.LogSystemEvent("config_reloaded", msg)
	return nil
}

func (s *supervisor) recoverAbortedSlotChecks(oldCfg *config.Config, diff slotDiff, inst *runtimeInstance) {
	if len(diff.Modified) == 0 && len(diff.Removed) == 0 {
		return
	}
	// Restore check loops for slots stopped before a failed ReloadConfig so oldCfg keeps running cleanly.
	oldByName := make(map[string]config.SlotConfig, len(oldCfg.Slots))
	for _, sl := range oldCfg.Slots {
		oldByName[sl.Name] = sl
	}
	var restore []config.SlotConfig
	for _, m := range diff.Modified {
		if oldSl, ok := oldByName[m.Name]; ok {
			restore = append(restore, oldSl)
		}
	}
	for _, r := range diff.Removed {
		if oldSl, ok := oldByName[r.Name]; ok {
			restore = append(restore, oldSl)
		}
	}
	inst.gateCtrl.ApplyReload(oldCfg, slotDiff{
		Unchanged: diff.Unchanged,
		Modified:  restore,
	})
}

func (s *supervisor) bootInstance(ctx context.Context) (*runtimeInstance, error) {
	in, err := s.prepareInputs(ctx)
	if err != nil {
		return nil, err
	}
	inst, err := s.startInstance(ctx, in)
	if err != nil {
		return nil, err
	}
	s.lastConfigHash = in.rawHash
	s.hasConfigHash = true
	s.hasBadConfigHash = false
	return inst, nil
}

func subCachePath(stateDir string) string {
	return filepath.Join(stateDir, "subscription.yaml")
}

// instanceInputs is everything startInstance needs: the validated config, the subscription to take
// bridges from and where it came from.
type instanceInputs struct {
	cfg        *config.Config
	rawHash    [32]byte
	parsedSub  *sub.Subscription
	fromRemote bool   // freshly downloaded (to be cached) rather than loaded from the local cache
	subWarn    string // set when the cached copy was used because the download failed
}

func (s *supervisor) prepareInputs(ctx context.Context) (*instanceInputs, error) {
	rawCfg, readErr := os.ReadFile(s.configPath)
	if readErr != nil {
		return nil, s.redactor.Error(fmt.Errorf("read config: %w", readErr))
	}
	s.redactor.AddFromRawYAML(rawCfg)
	rawHash := sha256.Sum256(rawCfg)

	cfg, err := config.Parse(rawCfg)
	if err != nil {
		return nil, s.redactor.Error(err)
	}
	registerConfigSecrets(s.redactor, cfg)

	subClient := &http.Client{Timeout: 30 * time.Second}
	parsedSub, err := sub.Fetch(ctx, subClient, cfg.Subscription.URL)
	if err != nil {
		fetchErr := s.redactor.Error(err)
		fmt.Fprintf(s.logOut, "warning: subscription fetch failed: %v\n", fetchErr)
		_ = s.eventLogger.LogSystemEvent("subscription_fetch_error", fetchErr.Error())

		cachedSub, cacheErr := sub.LoadFile(subCachePath(s.stateDir))
		if cacheErr != nil {
			return nil, fetchErr
		}
		registerSubscriptionSecrets(s.redactor, cachedSub)
		warnMsg := fmt.Sprintf("subscription fetch failed (%s); using cached local copy", fetchErr.Error())
		fmt.Fprintf(s.logOut, "warning: %s\n", warnMsg)
		_ = s.eventLogger.LogSystemEvent("subscription_cache_fallback", warnMsg)
		return &instanceInputs{cfg: cfg, rawHash: rawHash, parsedSub: cachedSub, subWarn: warnMsg}, nil
	}
	registerSubscriptionSecrets(s.redactor, parsedSub)
	return &instanceInputs{cfg: cfg, rawHash: rawHash, parsedSub: parsedSub, fromRemote: true}, nil
}

func (s *supervisor) startInstance(ctx context.Context, in *instanceInputs) (*runtimeInstance, error) {
	cfg, parsedSub, fromRemote, subWarn := in.cfg, in.parsedSub, in.fromRemote, in.subWarn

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

	if fromRemote {
		if err := sub.SaveFile(subCachePath(s.stateDir), parsedSub); err != nil {
			fmt.Fprintf(s.logOut, "warning: save subscription cache failed: %v\n", err)
			_ = s.eventLogger.LogSystemEvent("subscription_cache_error", err.Error())
		}
	}

	gateCtx, cancelGates := context.WithCancel(s.rootCtx)
	gateCtrl := NewGateController(proc, probeCfg, cfg, s.eventLogger, s.logOut, s.redactor)
	gateCtrl.Start(gateCtx)

	inst := &runtimeInstance{
		cfg:            cfg,
		parsedSub:      parsedSub,
		probeCfg:       probeCfg,
		missingBridges: slices.Clone(missing),
		subWarning:     subWarn,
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
		r.AddExitProxy(sl.ExitProxy)
		r.AddCredential(sl.ParsedExitProxy.Username, sl.ParsedExitProxy.Password)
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
