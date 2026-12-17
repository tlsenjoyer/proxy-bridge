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
)

const defaultGeoRequestTimeout = 10 * time.Second

// SlotState captures the live country-gate state of a single slot (exposed for status).
type SlotState struct {
	Name            string              `json:"name"`
	Port            int                 `json:"port"`
	Egress          string              `json:"egress"`
	ExpectedCountry string              `json:"expected_country"`
	GateOpen        bool                `json:"gate_open"`
	BlockReason     string              `json:"block_reason,omitempty"`
	LastCheck       time.Time           `json:"last_check,omitempty"`
	EgressIP        string              `json:"egress_ip,omitempty"`
	Services        []geo.ServiceResult `json:"services,omitempty"`
}

// GateController runs initial and periodic country checks for all slots and controls Mihomo gates.
type GateController struct {
	proc        *mihomo.Process
	probeAddr   string
	probeSecret string
	services    []string
	interval    time.Duration
	slots       []config.SlotConfig
	logger      *EventLogger
	logOut      io.Writer

	mu        sync.RWMutex
	states    map[string]*SlotState
	slotOrder []string
	wg        sync.WaitGroup
}

// NewGateController constructs a GateController with all slots initialized as blocked until their first check passes.
func NewGateController(
	proc *mihomo.Process,
	probe mihomo.ProbeConfig,
	cfg *config.Config,
	logger *EventLogger,
	logOut io.Writer,
) *GateController {
	states := make(map[string]*SlotState, len(cfg.Slots))
	order := make([]string, 0, len(cfg.Slots))
	for _, s := range cfg.Slots {
		states[s.Name] = &SlotState{
			Name:            s.Name,
			Port:            s.Port,
			Egress:          s.ParsedEgress.Redacted(),
			ExpectedCountry: s.Country,
			GateOpen:        false,
			BlockReason:     "initial country check pending",
		}
		order = append(order, s.Name)
	}
	return &GateController{
		proc:        proc,
		probeAddr:   fmt.Sprintf("127.0.0.1:%d", probe.Port),
		probeSecret: probe.Secret,
		services:    slices.Clone(cfg.CountryCheck.Services),
		interval:    cfg.CountryCheck.Interval,
		slots:       slices.Clone(cfg.Slots),
		logger:      logger,
		logOut:      logOut,
		states:      states,
		slotOrder:   order,
	}
}

// Start launches per-slot country-check loops (initial check immediately, then periodic).
func (g *GateController) Start(ctx context.Context) {
	for _, slot := range g.slots {
		g.wg.Add(1)
		go func(s config.SlotConfig) {
			defer g.wg.Done()
			g.runSlotLoop(ctx, s)
		}(slot)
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
		st := g.states[name]
		cp := *st
		cp.Services = slices.Clone(st.Services)
		out = append(out, cp)
	}
	return out
}

func (g *GateController) runSlotLoop(ctx context.Context, slot config.SlotConfig) {
	g.checkAndApply(ctx, slot)

	ticker := time.NewTicker(g.interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			g.checkAndApply(ctx, slot)
		}
	}
}

func (g *GateController) checkAndApply(ctx context.Context, slot config.SlotConfig) {
	dec := geo.CheckSlot(
		ctx,
		g.probeAddr,
		"probe-"+slot.Name,
		g.probeSecret,
		slot.Country,
		g.services,
		defaultGeoRequestTimeout,
	)
	if ctx.Err() != nil {
		return
	}

	now := time.Now().UTC()

	g.mu.RLock()
	cur := g.states[slot.Name]
	checkedBefore := !cur.LastCheck.IsZero()
	prevOpen := cur.GateOpen
	prevReason := cur.BlockReason
	g.mu.RUnlock()

	if dec.Allow {
		if !prevOpen || !checkedBefore {
			if err := g.proc.SetSlotGate(ctx, slot.Name, true); err != nil {
				if ctx.Err() == nil && g.logOut != nil {
					fmt.Fprintf(g.logOut, "warning: unlock slot %q failed: %v\n", slot.Name, err)
				}
				return
			}
		}
		g.mu.Lock()
		st := g.states[slot.Name]
		st.GateOpen = true
		st.BlockReason = ""
		st.LastCheck = now
		st.EgressIP = dec.EgressIP
		st.Services = slices.Clone(dec.Results)
		g.mu.Unlock()

		if !prevOpen || !checkedBefore {
			if err := g.logger.LogSlotEvent(SlotLogEvent{
				Time:            now.Format(time.RFC3339Nano),
				Event:           "slot_unlocked",
				Slot:            slot.Name,
				ExpectedCountry: slot.Country,
				Gate:            "open",
				EgressIP:        dec.EgressIP,
				Services:        dec.Results,
			}); err != nil && g.logOut != nil {
				fmt.Fprintf(g.logOut, "warning: write proxy-bridge.log: %v\n", err)
			}
		}
		return
	}

	// Block slot: flip gate to REJECT first, then drop active connections on this slot.
	if prevOpen || !checkedBefore {
		if err := g.proc.SetSlotGate(ctx, slot.Name, false); err != nil {
			if ctx.Err() == nil && g.logOut != nil {
				fmt.Fprintf(g.logOut, "warning: block slot %q failed: %v\n", slot.Name, err)
			}
			return
		}
		if err := g.proc.CloseSlotConnections(ctx, slot.Name); err != nil && ctx.Err() == nil && g.logOut != nil {
			fmt.Fprintf(g.logOut, "warning: close connections for slot %q failed: %v\n", slot.Name, err)
		}
	}

	g.mu.Lock()
	st := g.states[slot.Name]
	st.GateOpen = false
	st.BlockReason = dec.Reason
	st.LastCheck = now
	st.EgressIP = dec.EgressIP
	st.Services = slices.Clone(dec.Results)
	g.mu.Unlock()

	if !checkedBefore || prevOpen || prevReason != dec.Reason {
		if err := g.logger.LogSlotEvent(SlotLogEvent{
			Time:            now.Format(time.RFC3339Nano),
			Event:           "slot_blocked",
			Slot:            slot.Name,
			ExpectedCountry: slot.Country,
			Gate:            "blocked",
			EgressIP:        dec.EgressIP,
			Reason:          dec.Reason,
			Services:        dec.Results,
		}); err != nil && g.logOut != nil {
			fmt.Fprintf(g.logOut, "warning: write proxy-bridge.log: %v\n", err)
		}
	}
}
