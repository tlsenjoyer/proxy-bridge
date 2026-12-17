package daemon

import (
	"context"
	"fmt"
	"io"
	"slices"
	"sync"
	"time"

	"github.com/tlsenjoyer/proxy-bridge/internal/config"
	"github.com/tlsenjoyer/proxy-bridge/internal/geo"
	"github.com/tlsenjoyer/proxy-bridge/internal/mihomo"
	"github.com/tlsenjoyer/proxy-bridge/internal/redact"
)

const defaultGeoRequestTimeout = 10 * time.Second

type gateBackend interface {
	SetSlotGate(ctx context.Context, slotName string, allow bool) error
	CloseSlotConnections(ctx context.Context, slotName string) error
	ProxyStatuses(ctx context.Context) (selected string, proxies map[string]mihomo.ProxyInfo, err error)
	TestProxyDelay(ctx context.Context, proxyName, checkURL string, timeout time.Duration) (int, error)
}

type slotRunner struct {
	cancel       context.CancelFunc
	done         chan struct{}
	resetTimerCh chan time.Duration
}

// SlotState captures the live country-gate state of a single slot (exposed for status).
type SlotState struct {
	Name            string              `json:"name"`
	Port            int                 `json:"port"`
	ExitProxy       string              `json:"exit_proxy"`
	ExpectedCountry string              `json:"expected_country"`
	State           string              `json:"state"`
	GateOpen        bool                `json:"gate_open"`
	BlockReason     string              `json:"block_reason,omitempty"`
	LastCheck       time.Time           `json:"last_check,omitempty"`
	ExitIP          string              `json:"exit_ip,omitempty"`
	Services        []geo.ServiceResult `json:"services,omitempty"`
	// GateError reports a failed Mihomo gate switch or connection close; it is retried every check.
	GateError string `json:"gate_error,omitempty"`
	// closePending is set while a block has been applied but dropping open connections failed.
	closePending bool
}

// GateController runs initial and periodic country checks for all slots and controls Mihomo gates.
type GateController struct {
	proc        gateBackend
	probeAddr   string
	probeSecret string
	logger      *EventLogger
	logOut      io.Writer
	redactor    *redact.Redactor

	mu             sync.RWMutex
	baseCtx        context.Context
	bridgeCheckURL string
	services       []string
	interval       time.Duration
	slots          []config.SlotConfig
	states         map[string]*SlotState
	slotOrder      []string
	runners        map[string]*slotRunner
	wg             sync.WaitGroup
	initWG         sync.WaitGroup
}

// NewGateController constructs a GateController with all slots initialized as blocked until their first check passes.
func NewGateController(
	proc *mihomo.Process,
	probe mihomo.ProbeConfig,
	cfg *config.Config,
	logger *EventLogger,
	logOut io.Writer,
	redactor *redact.Redactor,
) *GateController {
	return newGateControllerWithBackend(proc, probe, cfg, logger, logOut, redactor)
}

func newGateControllerWithBackend(
	proc gateBackend,
	probe mihomo.ProbeConfig,
	cfg *config.Config,
	logger *EventLogger,
	logOut io.Writer,
	redactor *redact.Redactor,
) *GateController {
	states := make(map[string]*SlotState, len(cfg.Slots))
	order := make([]string, 0, len(cfg.Slots))
	for _, s := range cfg.Slots {
		states[s.Name] = newCheckingSlotState(s)
		order = append(order, s.Name)
	}
	return &GateController{
		proc:           proc,
		probeAddr:      fmt.Sprintf("127.0.0.1:%d", probe.Port),
		probeSecret:    probe.Secret,
		bridgeCheckURL: cfg.BridgeCheck.URL,
		services:       slices.Clone(cfg.CountryCheck.Services),
		interval:       cfg.CountryCheck.Interval,
		slots:          slices.Clone(cfg.Slots),
		logger:         logger,
		logOut:         logOut,
		redactor:       redactor,
		states:         states,
		slotOrder:      order,
		runners:        make(map[string]*slotRunner, len(cfg.Slots)),
	}
}

func newCheckingSlotState(s config.SlotConfig) *SlotState {
	return &SlotState{
		Name:            s.Name,
		Port:            s.Port,
		ExitProxy:       s.ParsedExitProxy.Redacted(),
		ExpectedCountry: s.Country,
		State:           "checking",
		GateOpen:        false,
		BlockReason:     "initial country check pending",
	}
}

// Start launches per-slot country-check loops (initial check immediately, then periodic).
func (g *GateController) Start(ctx context.Context) {
	g.mu.Lock()
	g.baseCtx = ctx
	initialSlots := slices.Clone(g.slots)
	for _, slot := range initialSlots {
		g.initWG.Add(1)
		g.startSlotLocked(slot, true)
	}
	g.mu.Unlock()
}

func (g *GateController) startSlotLocked(slot config.SlotConfig, isInitial bool) {
	parentCtx := g.baseCtx
	if parentCtx == nil {
		parentCtx = context.Background()
	}
	if prev, ok := g.runners[slot.Name]; ok {
		prev.cancel()
	}
	slotCtx, cancel := context.WithCancel(parentCtx)
	runner := &slotRunner{
		cancel:       cancel,
		done:         make(chan struct{}),
		resetTimerCh: make(chan time.Duration, 1),
	}
	g.runners[slot.Name] = runner
	g.wg.Add(1)
	go func(s config.SlotConfig, r *slotRunner, init bool) {
		defer g.wg.Done()
		g.runSlotLoop(slotCtx, s, r, init)
	}(slot, runner, isInitial)
}

// StopSlots cancels the check goroutines for the named slots and waits for them to exit
// so no stale in-flight country check can unlock a modified or removed slot.
func (g *GateController) StopSlots(names []string) {
	if len(names) == 0 {
		return
	}
	var waitChs []chan struct{}
	g.mu.Lock()
	for _, name := range names {
		if r, ok := g.runners[name]; ok {
			r.cancel()
			waitChs = append(waitChs, r.done)
			delete(g.runners, name)
		}
	}
	g.mu.Unlock()

	for _, ch := range waitChs {
		<-ch
	}
}

// MarkSlotsChecking resets the live state of modified slots to checking/blocked prior to hot-reloading Mihomo.
func (g *GateController) MarkSlotsChecking(slots []config.SlotConfig) {
	if len(slots) == 0 {
		return
	}
	g.mu.Lock()
	for _, s := range slots {
		g.states[s.Name] = newCheckingSlotState(s)
	}
	g.mu.Unlock()
}

// ApplyReload updates GateController after a successful Mihomo ReloadConfig:
// unchanged slots stay open/running uninterrupted (with updated interval/services),
// removed slots are dropped, and modified/added slots begin fresh checks from checking/blocked state.
func (g *GateController) ApplyReload(newCfg *config.Config, diff slotDiff) {
	g.mu.Lock()
	defer g.mu.Unlock()

	intervalChanged := g.interval != newCfg.CountryCheck.Interval
	g.bridgeCheckURL = newCfg.BridgeCheck.URL
	g.services = slices.Clone(newCfg.CountryCheck.Services)
	g.interval = newCfg.CountryCheck.Interval

	for _, rem := range diff.Removed {
		if r, ok := g.runners[rem.Name]; ok {
			r.cancel()
			delete(g.runners, rem.Name)
		}
		delete(g.states, rem.Name)
	}

	newOrder := make([]string, 0, len(newCfg.Slots))
	for _, s := range newCfg.Slots {
		newOrder = append(newOrder, s.Name)
	}
	g.slotOrder = newOrder
	g.slots = slices.Clone(newCfg.Slots)

	if intervalChanged {
		for _, unc := range diff.Unchanged {
			if r, ok := g.runners[unc.Name]; ok {
				select {
				case <-r.resetTimerCh:
				default:
				}
				select {
				case r.resetTimerCh <- newCfg.CountryCheck.Interval:
				default:
				}
			}
		}
	}

	for _, mod := range diff.Modified {
		g.states[mod.Name] = newCheckingSlotState(mod)
		g.startSlotLocked(mod, false)
	}
	for _, add := range diff.Added {
		g.states[add.Name] = newCheckingSlotState(add)
		g.startSlotLocked(add, false)
	}
}

// WaitInitial waits until every slot has completed at least one country check or ctx expires.
func (g *GateController) WaitInitial(ctx context.Context) error {
	done := make(chan struct{})
	go func() {
		g.initWG.Wait()
		close(done)
	}()
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// Wait blocks until all slot country-check goroutines have exited.
func (g *GateController) Wait() {
	g.wg.Wait()
}

// Snapshot returns a thread-safe copy of all slot states in configured order.
func (g *GateController) Snapshot() []SlotState {
	g.mu.RLock()
	defer g.mu.RUnlock()
	out := make([]SlotState, 0, len(g.slotOrder))
	for _, name := range g.slotOrder {
		st, ok := g.states[name]
		if !ok {
			continue
		}
		cp := *st
		cp.Services = slices.Clone(st.Services)
		out = append(out, cp)
	}
	return out
}

func (g *GateController) getCheckSettings() (services []string, bridgeCheckURL string, interval time.Duration) {
	g.mu.RLock()
	defer g.mu.RUnlock()
	return slices.Clone(g.services), g.bridgeCheckURL, g.interval
}

func (g *GateController) runSlotLoop(ctx context.Context, slot config.SlotConfig, r *slotRunner, isInitial bool) {
	defer close(r.done)
	g.checkAndApply(ctx, slot)
	if isInitial {
		g.initWG.Done()
	}

	_, _, interval := g.getCheckSettings()
	if interval <= 0 {
		interval = config.DefaultCountryCheckInt
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case newInterval := <-r.resetTimerCh:
			if newInterval > 0 {
				ticker.Reset(newInterval)
			}
		case <-ticker.C:
			g.checkAndApply(ctx, slot)
		}
	}
}

func (g *GateController) checkAndApply(ctx context.Context, slot config.SlotConfig) {
	services, bridgeCheckURL, _ := g.getCheckSettings()
	dec := geo.CheckSlot(
		ctx,
		g.probeAddr,
		"probe-"+slot.Name,
		g.probeSecret,
		slot.Country,
		services,
		defaultGeoRequestTimeout,
	)
	if ctx.Err() != nil {
		return
	}

	g.applyDecision(ctx, slot, dec, bridgeCheckURL)
}

// applyDecision makes Mihomo's gate and the live slot state follow a country-check decision.
func (g *GateController) applyDecision(ctx context.Context, slot config.SlotConfig, dec geo.Decision, bridgeCheckURL string) {
	now := time.Now().UTC()

	g.mu.RLock()
	cur, ok := g.states[slot.Name]
	if !ok {
		g.mu.RUnlock()
		return
	}
	checkedBefore := !cur.LastCheck.IsZero()
	prevOpen := cur.GateOpen
	prevReason := cur.BlockReason
	closePending := cur.closePending
	g.mu.RUnlock()

	if dec.Allow {
		if !prevOpen || !checkedBefore {
			if err := g.proc.SetSlotGate(ctx, slot.Name, true); err != nil {
				g.recordGateFailure(ctx, slot.Name, fmt.Sprintf("failed to open slot gate: %v", err))
				return
			}
		}
		g.mu.Lock()
		st, exists := g.states[slot.Name]
		if !exists {
			g.mu.Unlock()
			return
		}
		st.State = "open"
		st.GateOpen = true
		st.BlockReason = ""
		st.GateError = ""
		st.closePending = false
		st.LastCheck = now
		st.ExitIP = dec.ExitIP
		st.Services = slices.Clone(dec.Results)
		g.mu.Unlock()

		if !prevOpen || !checkedBefore {
			if err := g.logger.LogSlotEvent(SlotLogEvent{
				Time:            now.Format(time.RFC3339Nano),
				Event:           "slot_unlocked",
				Slot:            slot.Name,
				ExpectedCountry: slot.Country,
				Gate:            "open",
				ExitIP:          dec.ExitIP,
				Services:        dec.Results,
			}); err != nil && g.logOut != nil {
				fmt.Fprintf(g.logOut, "warning: write proxy-bridge.log: %v\n", err)
			}
		}
		return
	}

	// Block slot: flip gate to REJECT first, then drop active connections on this slot.
	// Neither step may be recorded as done unless Mihomo confirmed it, so a failure leaves the
	// state describing reality and the next check retries.
	if prevOpen || !checkedBefore {
		if err := g.proc.SetSlotGate(ctx, slot.Name, false); err != nil {
			g.recordGateFailure(ctx, slot.Name, fmt.Sprintf("failed to block slot gate: %v", err))
			return
		}
		closePending = true
	}
	gateError := ""
	if closePending {
		if err := g.proc.CloseSlotConnections(ctx, slot.Name); err != nil {
			if ctx.Err() != nil {
				return
			}
			gateError = g.redactText(fmt.Sprintf("failed to close active connections: %v", err))
			if g.logOut != nil {
				fmt.Fprintf(g.logOut, "warning: close connections for slot %q: %s\n", slot.Name, gateError)
			}
		} else {
			closePending = false
		}
	}

	reason := g.diagnoseFailureReason(ctx, slot, dec, bridgeCheckURL)
	reason = g.redactText(reason)

	g.mu.Lock()
	st, exists := g.states[slot.Name]
	if !exists {
		g.mu.Unlock()
		return
	}
	st.State = "blocked"
	st.GateOpen = false
	st.BlockReason = reason
	st.GateError = gateError
	st.closePending = closePending
	st.LastCheck = now
	st.ExitIP = dec.ExitIP
	st.Services = slices.Clone(dec.Results)
	g.mu.Unlock()

	if !checkedBefore || prevOpen || prevReason != reason {
		if err := g.logger.LogSlotEvent(SlotLogEvent{
			Time:            now.Format(time.RFC3339Nano),
			Event:           "slot_blocked",
			Slot:            slot.Name,
			ExpectedCountry: slot.Country,
			Gate:            "blocked",
			ExitIP:          dec.ExitIP,
			Reason:          reason,
			Services:        dec.Results,
		}); err != nil && g.logOut != nil {
			fmt.Fprintf(g.logOut, "warning: write proxy-bridge.log: %v\n", err)
		}
	}
}

func (g *GateController) redactText(s string) string {
	if g.redactor == nil {
		return s
	}
	return g.redactor.String(s)
}

// recordGateFailure leaves the slot state as it was (so the next check retries the switch) and
// surfaces the failure in status and the log.
func (g *GateController) recordGateFailure(ctx context.Context, slotName, msg string) {
	if ctx.Err() != nil {
		return
	}
	msg = g.redactText(msg)
	g.mu.Lock()
	if st, ok := g.states[slotName]; ok {
		st.GateError = msg
	}
	g.mu.Unlock()
	if g.logOut != nil {
		fmt.Fprintf(g.logOut, "warning: slot %q: %s\n", slotName, msg)
	}
	if err := g.logger.LogSlotEvent(SlotLogEvent{Event: "slot_gate_error", Slot: slotName, Reason: msg}); err != nil && g.logOut != nil {
		fmt.Fprintf(g.logOut, "warning: write proxy-bridge.log: %v\n", err)
	}
}

func (g *GateController) diagnoseFailureReason(ctx context.Context, slot config.SlotConfig, dec geo.Decision, bridgeCheckURL string) string {
	if dec.Reason != "no geo service determined country" {
		return dec.Reason
	}

	groupNow, proxies, err := g.proc.ProxyStatuses(ctx)
	if err != nil {
		return dec.Reason
	}

	var healthyBridge string
	if groupNow != "" && groupNow != "REJECT" {
		if info, ok := proxies[groupNow]; ok && info.Alive {
			healthyBridge = groupNow
		}
	}
	if healthyBridge == "" {
		if grp, ok := proxies["bridges"]; ok {
			for _, bName := range grp.All {
				if bName == "REJECT" {
					continue
				}
				if info, ok := proxies[bName]; ok && info.Alive {
					healthyBridge = bName
					break
				}
			}
		}
	}

	if healthyBridge == "" {
		return "all bridges unavailable"
	}

	if _, delayErr := g.proc.TestProxyDelay(ctx, "exit-"+slot.Name, bridgeCheckURL, 3*time.Second); delayErr != nil {
		return fmt.Sprintf("exit proxy %s failed over healthy bridge %q", slot.ParsedExitProxy.Redacted(), healthyBridge)
	}
	return dec.Reason
}
