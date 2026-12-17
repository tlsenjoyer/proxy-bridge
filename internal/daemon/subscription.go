package daemon

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"path/filepath"
	"slices"
	"sync"
	"time"

	"github.com/tlsenjoyer/proxy-bridge/internal/config"
	"github.com/tlsenjoyer/proxy-bridge/internal/mihomo"
	"github.com/tlsenjoyer/proxy-bridge/internal/sub"
)

func (s *supervisor) currentRefreshInterval() time.Duration {
	s.stateMu.RLock()
	defer s.stateMu.RUnlock()
	if s.current != nil && s.current.cfg != nil && s.current.cfg.Subscription.RefreshInterval > 0 {
		return s.current.cfg.Subscription.RefreshInterval
	}
	return config.DefaultSubRefreshInterval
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

func subCachePath(stateDir string) string {
	return filepath.Join(stateDir, "subscription.yaml")
}
