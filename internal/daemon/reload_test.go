package daemon

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tlsenjoyer/proxy-bridge/internal/config"
	"github.com/tlsenjoyer/proxy-bridge/internal/mihomo"
	"github.com/tlsenjoyer/proxy-bridge/internal/redact"
	"github.com/tlsenjoyer/proxy-bridge/internal/testkit"
)

type fakeGateBackend struct {
	mu          sync.Mutex
	gates       map[string]bool
	closedCount map[string]int
}

func newFakeGateBackend() *fakeGateBackend {
	return &fakeGateBackend{
		gates:       make(map[string]bool),
		closedCount: make(map[string]int),
	}
}

func (f *fakeGateBackend) SetSlotGate(_ context.Context, slotName string, allow bool) error {
	f.mu.Lock()
	f.gates[slotName] = allow
	f.mu.Unlock()
	return nil
}

func (f *fakeGateBackend) CloseSlotConnections(_ context.Context, slotName string) error {
	f.mu.Lock()
	f.closedCount[slotName]++
	f.mu.Unlock()
	return nil
}

func (f *fakeGateBackend) ProxyStatuses(_ context.Context) (string, map[string]mihomo.ProxyInfo, error) {
	return "b1", map[string]mihomo.ProxyInfo{
		"b1": {Name: "b1", Alive: true},
	}, nil
}

func (f *fakeGateBackend) TestProxyDelay(_ context.Context, _, _ string, _ time.Duration) (int, error) {
	return 10, nil
}

func (f *fakeGateBackend) Gate(slotName string) (bool, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	v, ok := f.gates[slotName]
	return v, ok
}

func TestDiffSlotsClassification(t *testing.T) {
	oldSlots := []config.SlotConfig{
		{Name: "slot-a", Port: 21001, Country: "US", ParsedExitProxy: config.ExitProxy{Scheme: "socks5", Host: "127.0.0.1", Port: 31001}},
		{Name: "slot-b", Port: 21002, Country: "US", ParsedExitProxy: config.ExitProxy{Scheme: "socks5", Host: "127.0.0.1", Port: 31002}},
		{Name: "slot-c", Port: 21003, Country: "DE", ParsedExitProxy: config.ExitProxy{Scheme: "http", Host: "127.0.0.1", Port: 31003}},
		{Name: "slot-rm", Port: 21004, Country: "NL", ParsedExitProxy: config.ExitProxy{Scheme: "socks5", Host: "127.0.0.1", Port: 31004}},
	}
	newSlots := []config.SlotConfig{
		{Name: "slot-a", Port: 21001, Country: "US", ParsedExitProxy: config.ExitProxy{Scheme: "socks5", Host: "127.0.0.1", Port: 31001}},
		{Name: "slot-b", Port: 21002, Country: "US", ParsedExitProxy: config.ExitProxy{Scheme: "socks5", Host: "127.0.0.1", Port: 32002}}, // exit changed
		{Name: "slot-c", Port: 21003, Country: "FR", ParsedExitProxy: config.ExitProxy{Scheme: "http", Host: "127.0.0.1", Port: 31003}},   // country changed
		{Name: "slot-add", Port: 21005, Country: "GB", ParsedExitProxy: config.ExitProxy{Scheme: "socks5", Host: "127.0.0.1", Port: 31005}},
	}

	diff := diffSlots(oldSlots, newSlots)
	if len(diff.Unchanged) != 1 || diff.Unchanged[0].Name != "slot-a" {
		t.Fatalf("Unchanged = %+v, want [slot-a]", diff.Unchanged)
	}
	if len(diff.Modified) != 2 || diff.Modified[0].Name != "slot-b" || diff.Modified[1].Name != "slot-c" {
		t.Fatalf("Modified = %+v, want [slot-b, slot-c]", diff.Modified)
	}
	if len(diff.Added) != 1 || diff.Added[0].Name != "slot-add" {
		t.Fatalf("Added = %+v, want [slot-add]", diff.Added)
	}
	if len(diff.Removed) != 1 || diff.Removed[0].Name != "slot-rm" {
		t.Fatalf("Removed = %+v, want [slot-rm]", diff.Removed)
	}
}

func TestGateControllerStopsModifiedSlotAndPreventsStaleUnlock(t *testing.T) {
	// Start an internal HTTP proxy that routes geo checks directly to our controllable GeoServer.
	geo1 := testkit.StartGeoServer(testkit.GeoRule{IP: "203.0.113.10", Country: "US"})
	defer geo1.Close()
	geo2 := testkit.StartGeoServer(testkit.GeoRule{IP: "203.0.113.10", Country: "US"})
	defer geo2.Close()

	var probeCount atomic.Int32
	probeProxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		probeCount.Add(1)
		req, err := http.NewRequestWithContext(r.Context(), http.MethodGet, r.URL.String(), nil)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		defer resp.Body.Close()
		w.WriteHeader(resp.StatusCode)
		buf := make([]byte, 4096)
		for {
			n, rerr := resp.Body.Read(buf)
			if n > 0 {
				_, _ = w.Write(buf[:n])
			}
			if rerr != nil {
				break
			}
		}
	}))
	defer probeProxy.Close()

	probeAddr := probeProxy.Listener.Addr().String()
	probeCfg := mihomo.ProbeConfig{
		Port:   mustParsePort(t, probeAddr),
		Secret: "probe-sec",
	}

	cfg1 := &config.Config{
		BridgeCheck: config.BridgeCheckConfig{URL: "http://127.0.0.1:1/h", Interval: time.Second},
		CountryCheck: config.CountryCheckConfig{
			Interval: 10 * time.Minute,
			Services: []string{geo1.URL() + "/g1", geo2.URL() + "/g2"},
		},
		Slots: []config.SlotConfig{
			{Name: "slot-a", Port: 21001, Country: "US", ParsedExitProxy: config.ExitProxy{Scheme: "socks5", Host: "127.0.0.1", Port: 31001}},
			{Name: "slot-b", Port: 21002, Country: "US", ParsedExitProxy: config.ExitProxy{Scheme: "socks5", Host: "127.0.0.1", Port: 31002}},
			{Name: "slot-rm", Port: 21003, Country: "US", ParsedExitProxy: config.ExitProxy{Scheme: "socks5", Host: "127.0.0.1", Port: 31003}},
		},
	}

	backend := newFakeGateBackend()
	redactor := redact.New()
	logger, err := OpenEventLogger(t.TempDir(), redactor)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = logger.Close() }()

	gc := newGateControllerWithBackend(backend, probeCfg, cfg1, logger, nil, redactor)
	ctx, cancel := context.WithCancel(context.Background())
	gc.Start(ctx)
	defer func() {
		cancel()
		gc.Wait()
	}()

	waitCtx, cancelWait := context.WithTimeout(ctx, 5*time.Second)
	defer cancelWait()
	if err := gc.WaitInitial(waitCtx); err != nil {
		t.Fatalf("WaitInitial: %v", err)
	}

	// Verify all 3 slots opened.
	snap1 := gc.Snapshot()
	if len(snap1) != 3 || !snap1[0].GateOpen || !snap1[1].GateOpen || !snap1[2].GateOpen {
		t.Fatalf("expected all initial slots open, got %+v", snap1)
	}
	origALastCheck := snap1[0].LastCheck

	// Hold geo servers before modifying slot-b and adding slot-c.
	geo1.Hold()
	geo2.Hold()

	cfg2 := &config.Config{
		BridgeCheck: config.BridgeCheckConfig{URL: "http://127.0.0.1:1/h", Interval: time.Second},
		CountryCheck: config.CountryCheckConfig{
			Interval: 100 * time.Millisecond,
			Services: []string{geo1.URL() + "/g1", geo2.URL() + "/g2"},
		},
		Slots: []config.SlotConfig{
			{Name: "slot-a", Port: 21001, Country: "US", ParsedExitProxy: config.ExitProxy{Scheme: "socks5", Host: "127.0.0.1", Port: 31001}},
			{Name: "slot-b", Port: 21002, Country: "DE", ParsedExitProxy: config.ExitProxy{Scheme: "socks5", Host: "127.0.0.1", Port: 32002}},
			{Name: "slot-add", Port: 21004, Country: "DE", ParsedExitProxy: config.ExitProxy{Scheme: "socks5", Host: "127.0.0.1", Port: 31004}},
		},
	}

	diff := diffSlots(cfg1.Slots, cfg2.Slots)
	gc.StopSlots(append(diff.ModifiedNames(), diff.RemovedNames()...))
	_ = backend.SetSlotGate(ctx, "slot-b", false)
	gc.MarkSlotsChecking(diff.Modified)
	gc.ApplyReload(cfg2, diff)

	// While geo check is held, slot-a MUST remain open with untouched LastCheck,
	// while slot-b and slot-add MUST be in checking/blocked state and slot-rm removed!
	snapMid := gc.Snapshot()
	if len(snapMid) != 3 {
		t.Fatalf("expected 3 slots after reload, got %+v", snapMid)
	}
	if snapMid[0].Name != "slot-a" || !snapMid[0].GateOpen || !snapMid[0].LastCheck.Equal(origALastCheck) {
		t.Fatalf("slot-a should stay uninterrupted, got %+v", snapMid[0])
	}
	if snapMid[1].Name != "slot-b" || snapMid[1].GateOpen || snapMid[1].State != "checking" {
		t.Fatalf("slot-b should be checking/blocked, got %+v", snapMid[1])
	}
	if snapMid[2].Name != "slot-add" || snapMid[2].GateOpen || snapMid[2].State != "checking" {
		t.Fatalf("slot-add should be checking/blocked, got %+v", snapMid[2])
	}
	if allowB, _ := backend.Gate("slot-b"); allowB {
		t.Fatalf("expected backend gate-slot-b to be false while checking")
	}

	// Release geo with DE so slot-b and slot-add unlock, and slot-a (unchanged, US) re-checks on new 100ms interval and blocks on mismatch!
	geo1.SetDefault(testkit.GeoRule{IP: "203.0.113.20", Country: "DE"})
	geo2.SetDefault(testkit.GeoRule{IP: "203.0.113.20", Country: "DE"})
	geo1.ReleaseHold()
	geo2.ReleaseHold()

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		s := gc.Snapshot()
		if len(s) == 3 && !s[0].GateOpen && s[0].State == "blocked" && s[1].GateOpen && s[2].GateOpen {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for slot-b/slot-add to unlock and slot-a to detect new interval mismatch; got %+v", gc.Snapshot())
}

func mustParsePort(t *testing.T, addr string) int {
	t.Helper()
	var port int
	for i := len(addr) - 1; i >= 0; i-- {
		if addr[i] == ':' {
			for _, ch := range addr[i+1:] {
				port = port*10 + int(ch-'0')
			}
			return port
		}
	}
	t.Fatalf("bad addr %q", addr)
	return 0
}
