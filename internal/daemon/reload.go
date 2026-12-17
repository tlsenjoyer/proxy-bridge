package daemon

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"time"

	"github.com/tlsenjoyer/proxy-bridge/internal/config"
	"github.com/tlsenjoyer/proxy-bridge/internal/mihomo"
	"github.com/tlsenjoyer/proxy-bridge/internal/sub"
)

type slotDiff struct {
	Unchanged []config.SlotConfig
	Modified  []config.SlotConfig
	Added     []config.SlotConfig
	Removed   []config.SlotConfig
}

func (d slotDiff) ModifiedNames() []string {
	out := make([]string, 0, len(d.Modified))
	for _, s := range d.Modified {
		out = append(out, s.Name)
	}
	return out
}

func (d slotDiff) RemovedNames() []string {
	out := make([]string, 0, len(d.Removed))
	for _, s := range d.Removed {
		out = append(out, s.Name)
	}
	return out
}

func diffSlots(oldSlots, newSlots []config.SlotConfig) slotDiff {
	oldByName := make(map[string]config.SlotConfig, len(oldSlots))
	for _, s := range oldSlots {
		oldByName[s.Name] = s
	}

	seenNew := make(map[string]struct{}, len(newSlots))
	var diff slotDiff

	for _, ns := range newSlots {
		seenNew[ns.Name] = struct{}{}
		os, exists := oldByName[ns.Name]
		if !exists {
			diff.Added = append(diff.Added, ns)
			continue
		}
		if slotGateConfigEqual(os, ns) {
			diff.Unchanged = append(diff.Unchanged, ns)
		} else {
			diff.Modified = append(diff.Modified, ns)
		}
	}

	for _, os := range oldSlots {
		if _, ok := seenNew[os.Name]; !ok {
			diff.Removed = append(diff.Removed, os)
		}
	}
	return diff
}

func slotGateConfigEqual(a, b config.SlotConfig) bool {
	return a.Name == b.Name &&
		a.Port == b.Port &&
		a.Country == b.Country &&
		a.ParsedExitProxy == b.ParsedExitProxy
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
