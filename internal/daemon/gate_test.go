package daemon

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/tlsenjoyer/proxy-bridge/internal/config"
	"github.com/tlsenjoyer/proxy-bridge/internal/geo"
	"github.com/tlsenjoyer/proxy-bridge/internal/mihomo"
	"github.com/tlsenjoyer/proxy-bridge/internal/redact"
)

// flakyGateBackend lets a test fail gate switches and connection closes on demand.
type flakyGateBackend struct {
	*fakeGateBackend
	failGate  bool
	failClose bool
}

func (f *flakyGateBackend) SetSlotGate(ctx context.Context, slotName string, allow bool) error {
	if f.failGate {
		return errors.New("controller unreachable")
	}
	return f.fakeGateBackend.SetSlotGate(ctx, slotName, allow)
}

func (f *flakyGateBackend) CloseSlotConnections(ctx context.Context, slotName string) error {
	if f.failClose {
		return errors.New("close failed")
	}
	return f.fakeGateBackend.CloseSlotConnections(ctx, slotName)
}

func newTestGate(t *testing.T, backend gateBackend) (*GateController, config.SlotConfig) {
	t.Helper()
	slot := config.SlotConfig{
		Name: "s1", Port: 21001, Country: "US",
		ParsedExitProxy: config.ExitProxy{Scheme: "socks5", Host: "127.0.0.1", Port: 31001},
	}
	cfg := &config.Config{Slots: []config.SlotConfig{slot}}
	g := newGateControllerWithBackend(backend, mihomo.ProbeConfig{Port: 1, Secret: "x"}, cfg, nil, nil, redact.New())
	return g, slot
}

func slotState(t *testing.T, g *GateController) SlotState {
	t.Helper()
	snap := g.Snapshot()
	if len(snap) != 1 {
		t.Fatalf("snapshot has %d slots", len(snap))
	}
	return snap[0]
}

var (
	allowDecision = geo.Decision{Allow: true, ExitIP: "203.0.113.1"}
	blockDecision = geo.Decision{Allow: false, Reason: "country mismatch: expected US", ExitIP: "198.51.100.1"}
)

func TestFailedGateOpenKeepsSlotBlockedReportsErrorAndRetries(t *testing.T) {
	backend := &flakyGateBackend{fakeGateBackend: newFakeGateBackend(), failGate: true}
	g, slot := newTestGate(t, backend)
	ctx := context.Background()

	g.applyDecision(ctx, slot, allowDecision, "")
	st := slotState(t, g)
	if st.GateOpen || st.State == "open" {
		t.Fatalf("slot must not be reported open when the gate switch failed: %+v", st)
	}
	if !strings.Contains(st.GateError, "controller unreachable") {
		t.Fatalf("GateError = %q, want the controller failure", st.GateError)
	}
	if !st.LastCheck.IsZero() {
		t.Fatalf("failed apply must not record a completed check: %+v", st)
	}

	backend.failGate = false
	g.applyDecision(ctx, slot, allowDecision, "")
	st = slotState(t, g)
	if !st.GateOpen || st.State != "open" || st.GateError != "" {
		t.Fatalf("next tick must retry and open the slot, got %+v", st)
	}
	if open, _ := backend.Gate("s1"); !open {
		t.Fatal("gate was never opened in the backend")
	}
}

func TestFailedBlockLeavesSlotOpenReportsErrorAndRetries(t *testing.T) {
	backend := &flakyGateBackend{fakeGateBackend: newFakeGateBackend()}
	g, slot := newTestGate(t, backend)
	ctx := context.Background()

	g.applyDecision(ctx, slot, allowDecision, "")
	backend.failGate = true
	g.applyDecision(ctx, slot, blockDecision, "")
	st := slotState(t, g)
	if !st.GateOpen || st.State != "open" {
		t.Fatalf("gate is still open in Mihomo, state must say so: %+v", st)
	}
	if !strings.Contains(st.GateError, "controller unreachable") {
		t.Fatalf("GateError = %q, want the controller failure", st.GateError)
	}

	backend.failGate = false
	g.applyDecision(ctx, slot, blockDecision, "")
	st = slotState(t, g)
	if st.GateOpen || st.State != "blocked" || st.GateError != "" {
		t.Fatalf("next tick must retry and block the slot, got %+v", st)
	}
}

func TestFailedConnectionCloseIsReportedAndRetriedWhileBlocked(t *testing.T) {
	backend := &flakyGateBackend{fakeGateBackend: newFakeGateBackend()}
	g, slot := newTestGate(t, backend)
	ctx := context.Background()

	g.applyDecision(ctx, slot, allowDecision, "")
	backend.failClose = true
	g.applyDecision(ctx, slot, blockDecision, "")
	st := slotState(t, g)
	if st.GateOpen || st.State != "blocked" {
		t.Fatalf("gate is REJECT in Mihomo, slot must be blocked: %+v", st)
	}
	if !strings.Contains(st.GateError, "close failed") {
		t.Fatalf("GateError = %q, want the close failure", st.GateError)
	}

	backend.failClose = false
	g.applyDecision(ctx, slot, blockDecision, "")
	st = slotState(t, g)
	if st.GateError != "" {
		t.Fatalf("retry must clear GateError, got %+v", st)
	}
	if backend.closedCount["s1"] != 1 {
		t.Fatalf("connections closed %d times after retry, want 1", backend.closedCount["s1"])
	}
}
