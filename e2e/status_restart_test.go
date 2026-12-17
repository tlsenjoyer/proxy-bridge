package e2e_test

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/tlsenjoyer/proxy-bridge/internal/testkit"
)

type statusJSON struct {
	PID            int    `json:"pid"`
	MihomoPID      int    `json:"mihomo_pid"`
	SelectedBridge string `json:"selected_bridge"`
	Bridges        []struct {
		Name    string `json:"name"`
		Alive   bool   `json:"alive"`
		DelayMS int    `json:"delay_ms"`
		Missing bool   `json:"missing"`
	} `json:"bridges"`
	Slots []struct {
		Name            string    `json:"name"`
		Port            int       `json:"port"`
		ExitProxy       string    `json:"exit_proxy"`
		ExpectedCountry string    `json:"expected_country"`
		State           string    `json:"state"`
		GateOpen        bool      `json:"gate_open"`
		BlockReason     string    `json:"block_reason"`
		LastCheck       time.Time `json:"last_check"`
		ExitIP          string    `json:"exit_ip"`
		Services        []struct {
			Service string `json:"service"`
			IP      string `json:"ip"`
			Country string `json:"country"`
			Error   string `json:"error"`
		} `json:"services"`
	} `json:"slots"`
	Warnings []string `json:"warnings"`
}

func runStatusJSON(t *testing.T, bin, stateDir string) (statusJSON, string) {
	t.Helper()
	out, err := exec.Command(bin, "status", "--state-dir", stateDir, "--json").CombinedOutput()
	if err != nil {
		t.Fatalf("status --json failed: %v\noutput:\n%s", err, string(out))
	}
	var st statusJSON
	if err := json.Unmarshal(out, &st); err != nil {
		t.Fatalf("unmarshal status --json: %v\noutput:\n%s", err, string(out))
	}
	return st, string(out)
}

func runStatusHuman(t *testing.T, bin, stateDir string) string {
	t.Helper()
	out, err := exec.Command(bin, "status", "--state-dir", stateDir).CombinedOutput()
	if err != nil {
		t.Fatalf("status failed: %v\noutput:\n%s", err, string(out))
	}
	return string(out)
}

func TestStatusReflectsFailoverAllBridgesDownAndRedactsSecrets(t *testing.T) {
	bin := buildProxyBridgeBinary(t, "")
	targetSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("OK"))
	}))
	defer targetSrv.Close()

	healthSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer healthSrv.Close()

	bridge1, err := testkit.StartSOCKS5Proxy("bridge1-user", "bridge1-pass")
	if err != nil {
		t.Fatal(err)
	}
	defer bridge1.Close()

	bridge2, err := testkit.StartSOCKS5Proxy("bridge2-user", "bridge2-pass")
	if err != nil {
		t.Fatal(err)
	}
	defer bridge2.Close()

	tracker := testkit.NewExitTracker()
	eg1, err := testkit.StartSOCKS5Proxy("eg1-user", "eg1-pass")
	if err != nil {
		t.Fatal(err)
	}
	eg1.Label = "eg1"
	eg1.Tracker = tracker
	defer eg1.Close()

	eg2, err := testkit.StartHTTPProxy("eg2-user", "eg2-pass", false)
	if err != nil {
		t.Fatal(err)
	}
	eg2.Label = "eg2"
	eg2.Tracker = tracker
	defer eg2.Close()

	geo1 := testkit.StartGeoServerWithTracker(testkit.GeoRule{IP: "203.0.113.10", Country: "US"}, tracker)
	geo1.SetForLabel("eg2", testkit.GeoRule{IP: "198.51.100.20", Country: "DE"})
	defer geo1.Close()
	geo2 := testkit.StartGeoServerWithTracker(testkit.GeoRule{IP: "203.0.113.10", Country: "US"}, tracker)
	geo2.SetForLabel("eg2", testkit.GeoRule{IP: "198.51.100.20", Country: "DE"})
	defer geo2.Close()

	b1H, b1P := bridge1.HostPort()
	b2H, b2P := bridge2.HostPort()
	subYAML := fmt.Sprintf(`
proxies:
  - name: "bridge-1"
    type: socks5
    server: %s
    port: %d
    username: bridge1-user
    password: bridge1-pass
  - name: "bridge-2"
    type: socks5
    server: %s
    port: %d
    username: bridge2-user
    password: bridge2-pass
`, b1H, b1P, b2H, b2P)

	subSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(subYAML))
	}))
	defer subSrv.Close()

	slotPorts := testkit.ReserveLoopbackPorts(t, 2)
	subSecretURL := subSrv.URL + "/sub-secret-path?token=sub-query-secret"
	cfgYAML := fmt.Sprintf(`
subscription:
  url: %q
bridges:
  - "bridge-1"
  - "bridge-2"
bridge_check:
  url: %q
  interval: "1s"
country_check:
  interval: "200ms"
  services:
    - %q
    - %q
slots:
  - name: "slot-1"
    port: %d
    exit_proxy: %q
    country: "US"
  - name: "slot-2"
    port: %d
    exit_proxy: %q
    country: "DE"
`, subSecretURL, healthSrv.URL+"/health", geo1.URL()+"/g1", geo2.URL()+"/g2",
		slotPorts[0], fmt.Sprintf("socks5://eg1-user:eg1-pass@%s", eg1.Addr()),
		slotPorts[1], fmt.Sprintf("http://eg2-user:eg2-pass@%s", eg2.Addr()))

	stateDir, logs := startProxyBridgeWithState(t, cfgYAML, slotPorts)
	waitSlotsUnlocked(t, stateDir, []string{"slot-1", "slot-2"}, logs)

	// Verify control.json owner-only permissions.
	ctrlPath := filepath.Join(stateDir, "control.json")
	ctrlInfo, err := os.Stat(ctrlPath)
	if err != nil {
		t.Fatalf("stat control.json: %v", err)
	}
	if runtime.GOOS != "windows" && ctrlInfo.Mode().Perm() != 0o600 {
		t.Fatalf("control.json perm = %04o, want 0600", ctrlInfo.Mode().Perm())
	}

	// Wait until Mihomo health check populates bridge delays.
	var st statusJSON
	var rawJSON string
	waitCondition(t, 5*time.Second, func() bool {
		st, rawJSON = runStatusJSON(t, bin, stateDir)
		return st.SelectedBridge == "bridge-1" &&
			len(st.Bridges) == 2 &&
			st.Bridges[0].Alive &&
			st.Bridges[1].Alive
	}, "expected bridge-1 selected and both bridges alive in status")

	if st.MihomoPID <= 0 || st.PID <= 0 {
		t.Fatalf("expected positive PIDs in status, got pid=%d mihomo_pid=%d", st.PID, st.MihomoPID)
	}
	if len(st.Slots) != 2 {
		t.Fatalf("expected 2 slots in status, got %d", len(st.Slots))
	}

	s1 := st.Slots[0]
	if s1.Name != "slot-1" || s1.Port != slotPorts[0] || s1.ExitProxy != "socks5://"+eg1.Addr() ||
		s1.ExpectedCountry != "US" || s1.State != "open" || !s1.GateOpen || s1.BlockReason != "" ||
		s1.LastCheck.IsZero() || s1.ExitIP != "203.0.113.10" || len(s1.Services) != 2 {
		t.Fatalf("unexpected slot-1 status: %+v", s1)
	}
	if s1.Services[0].Country != "US" || s1.Services[1].Country != "US" {
		t.Fatalf("unexpected slot-1 geo services: %+v", s1.Services)
	}

	s2 := st.Slots[1]
	if s2.Name != "slot-2" || s2.Port != slotPorts[1] || s2.ExitProxy != "http://"+eg2.Addr() ||
		s2.ExpectedCountry != "DE" || s2.State != "open" || !s2.GateOpen ||
		s2.ExitIP != "198.51.100.20" || len(s2.Services) != 2 {
		t.Fatalf("unexpected slot-2 status: %+v", s2)
	}

	humanOut := runStatusHuman(t, bin, stateDir)
	for _, wantTerm := range []string{
		"Выбранный мост: bridge-1",
		"Мосты:",
		"bridge-1",
		"bridge-2",
		"Слоты:",
		"slot-1",
		fmt.Sprintf("127.0.0.1:%d", slotPorts[0]),
		"Выходной прокси: socks5://" + eg1.Addr(),
		"Ожидаемая страна: US",
		"Выходной IP: 203.0.113.10",
	} {
		if !strings.Contains(humanOut, wantTerm) {
			t.Fatalf("human status missing %q:\n%s", wantTerm, humanOut)
		}
	}

	// Stop bridge-1 -> failover to bridge-2 -> verify status updates selected bridge and availability.
	_ = bridge1.Close()
	waitCondition(t, 8*time.Second, func() bool {
		st, rawJSON = runStatusJSON(t, bin, stateDir)
		return st.SelectedBridge == "bridge-2" && !st.Bridges[0].Alive && st.Bridges[1].Alive
	}, "expected status to reflect failover to bridge-2")

	// Traffic continues through bridge-2.
	if body, code, err := httpGetViaSlot(fmt.Sprintf("127.0.0.1:%d", slotPorts[0]), targetSrv.URL); err != nil || code != http.StatusOK || body != "OK" {
		t.Fatalf("slot-1 traffic failed after failover: code=%d body=%q err=%v", code, body, err)
	}

	// Stop bridge-2 as well -> all bridges down -> status MUST report selected_bridge == "none" (not a dead bridge).
	_ = bridge2.Close()
	waitCondition(t, 8*time.Second, func() bool {
		st, rawJSON = runStatusJSON(t, bin, stateDir)
		return st.SelectedBridge == "none" && !st.Bridges[0].Alive && !st.Bridges[1].Alive
	}, "expected status selected_bridge=='none' when all bridges are down")

	// Verify zero synthetic secrets leaked in JSON status, human status, stdout/stderr, or proxy-bridge.log.
	rawLogBytes, _ := os.ReadFile(filepath.Join(stateDir, "proxy-bridge.log"))
	secrets := []string{
		"sub-secret-path", "sub-query-secret",
		"bridge1-user", "bridge1-pass", "bridge2-user", "bridge2-pass",
		"eg1-user", "eg1-pass", "eg2-user", "eg2-pass",
	}
	for _, secret := range secrets {
		for label, text := range map[string]string{
			"status_json":  rawJSON,
			"status_human": humanOut,
			"daemon_logs":  logs.String(),
			"event_log":    string(rawLogBytes),
		} {
			if strings.Contains(text, secret) {
				t.Fatalf("secret %q leaked in %s:\n%s", secret, label, text)
			}
		}
	}
}

func TestStatusDistinguishesSlotExitFailureOverHealthyBridge(t *testing.T) {
	bin := buildProxyBridgeBinary(t, "")
	targetSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("OK"))
	}))
	defer targetSrv.Close()

	healthSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer healthSrv.Close()

	bridge1, err := testkit.StartSOCKS5Proxy("b1-u-sec", "b1-p-sec")
	if err != nil {
		t.Fatal(err)
	}
	defer bridge1.Close()

	tracker := testkit.NewExitTracker()
	eg1, err := testkit.StartSOCKS5Proxy("eg1-u-sec", "eg1-p-sec")
	if err != nil {
		t.Fatal(err)
	}
	eg1.Label = "eg1"
	eg1.Tracker = tracker
	defer eg1.Close()

	// Start eg2 initially healthy, then shut it down to verify live transition to exit failure.
	eg2, err := testkit.StartHTTPProxy("eg2-u-sec", "eg2-p-sec", false)
	if err != nil {
		t.Fatal(err)
	}
	eg2.Label = "eg2"
	eg2.Tracker = tracker
	eg2Addr := eg2.Addr()

	geo1 := testkit.StartGeoServerWithTracker(testkit.GeoRule{IP: "203.0.113.10", Country: "US"}, tracker)
	geo1.SetForLabel("eg2", testkit.GeoRule{IP: "198.51.100.20", Country: "DE"})
	defer geo1.Close()
	geo2 := testkit.StartGeoServerWithTracker(testkit.GeoRule{IP: "203.0.113.10", Country: "US"}, tracker)
	geo2.SetForLabel("eg2", testkit.GeoRule{IP: "198.51.100.20", Country: "DE"})
	defer geo2.Close()

	b1H, b1P := bridge1.HostPort()
	subYAML := fmt.Sprintf(`
proxies:
  - name: "bridge-1"
    type: socks5
    server: %s
    port: %d
    username: b1-u-sec
    password: b1-p-sec
`, b1H, b1P)

	subSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(subYAML))
	}))
	defer subSrv.Close()

	slotPorts := testkit.ReserveLoopbackPorts(t, 2)
	cfgYAML := fmt.Sprintf(`
subscription:
  url: %q
bridges:
  - "bridge-1"
bridge_check:
  url: %q
  interval: "1s"
country_check:
  interval: "200ms"
  services:
    - %q
    - %q
slots:
  - name: "slot-1"
    port: %d
    exit_proxy: %q
    country: "US"
  - name: "slot-2"
    port: %d
    exit_proxy: %q
    country: "DE"
`, subSrv.URL+"/sub-secret-exit", healthSrv.URL+"/health", geo1.URL()+"/g1", geo2.URL()+"/g2",
		slotPorts[0], fmt.Sprintf("socks5://eg1-u-sec:eg1-p-sec@%s", eg1.Addr()),
		slotPorts[1], fmt.Sprintf("http://eg2-u-sec:eg2-p-sec@%s", eg2Addr))

	stateDir, logs := startProxyBridgeWithState(t, cfgYAML, slotPorts)
	waitSlotsUnlocked(t, stateDir, []string{"slot-1", "slot-2"}, logs)

	// Kill eg2 while bridge-1 and slot-1 remain healthy.
	_ = eg2.Close()

	var st statusJSON
	var rawJSON string
	waitCondition(t, 8*time.Second, func() bool {
		st, rawJSON = runStatusJSON(t, bin, stateDir)
		if len(st.Slots) != 2 || st.SelectedBridge != "bridge-1" {
			return false
		}
		s2 := st.Slots[1]
		return s2.State == "blocked" && !s2.GateOpen &&
			strings.Contains(s2.BlockReason, "exit_proxy") &&
			strings.Contains(s2.BlockReason, "bridge-1")
	}, fmt.Sprintf("expected slot-2 to report exit failure over healthy bridge-1; last status:\n%s", rawJSON))

	// Sibling slot-1 MUST remain open and working.
	if st.Slots[0].State != "open" || !st.Slots[0].GateOpen {
		t.Fatalf("expected sibling slot-1 to remain open, got %+v", st.Slots[0])
	}
	if body, code, err := httpGetViaSlot(fmt.Sprintf("127.0.0.1:%d", slotPorts[0]), targetSrv.URL); err != nil || code != http.StatusOK || body != "OK" {
		t.Fatalf("slot-1 traffic failed while slot-2 exit was down: code=%d body=%q err=%v", code, body, err)
	}

	// Both geo service entries on slot-2 must record errors (and no IP/country).
	s2 := st.Slots[1]
	if len(s2.Services) != 2 || s2.Services[0].Error == "" || s2.Services[1].Error == "" {
		t.Fatalf("expected both geo services to report errors for failed exit, got %+v", s2.Services)
	}

	humanOut := runStatusHuman(t, bin, stateDir)
	if !strings.Contains(humanOut, "блокировка слота") || !strings.Contains(humanOut, "Причина блокировки слота:") {
		t.Fatalf("human status missing slot block reason:\n%s", humanOut)
	}

	// Ensure zero secret leaks across status outputs and logs.
	rawLogBytes, _ := os.ReadFile(filepath.Join(stateDir, "proxy-bridge.log"))
	for _, secret := range []string{"sub-secret-exit", "b1-u-sec", "b1-p-sec", "eg1-u-sec", "eg1-p-sec", "eg2-u-sec", "eg2-p-sec"} {
		for label, text := range map[string]string{
			"status_json":  rawJSON,
			"status_human": humanOut,
			"daemon_logs":  logs.String(),
			"event_log":    string(rawLogBytes),
		} {
			if strings.Contains(text, secret) {
				t.Fatalf("secret %q leaked in %s:\n%s", secret, label, text)
			}
		}
	}
}

func TestRestartRestoresMihomoAndSlotsCleanly(t *testing.T) {
	bin := buildProxyBridgeBinary(t, "")
	mihomoBin := findMihomoBinary(t)

	targetSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("RESTART_OK"))
	}))
	defer targetSrv.Close()

	healthSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer healthSrv.Close()

	bridge1, err := testkit.StartSOCKS5Proxy("rst-bu", "rst-bp")
	if err != nil {
		t.Fatal(err)
	}
	defer bridge1.Close()

	tracker := testkit.NewExitTracker()
	eg1, err := testkit.StartSOCKS5Proxy("rst-e1u", "rst-e1p")
	if err != nil {
		t.Fatal(err)
	}
	eg1.Label = "eg1"
	eg1.Tracker = tracker
	defer eg1.Close()

	eg2, err := testkit.StartHTTPProxy("rst-e2u", "rst-e2p", false)
	if err != nil {
		t.Fatal(err)
	}
	eg2.Label = "eg2"
	eg2.Tracker = tracker
	defer eg2.Close()

	eg3, err := testkit.StartSOCKS5Proxy("rst-e3u", "rst-e3p")
	if err != nil {
		t.Fatal(err)
	}
	eg3.Label = "eg3"
	eg3.Tracker = tracker
	defer eg3.Close()

	geo1 := testkit.StartGeoServerWithTracker(testkit.GeoRule{IP: "203.0.113.10", Country: "US"}, tracker)
	geo1.SetForLabel("eg2", testkit.GeoRule{IP: "198.51.100.20", Country: "DE"})
	geo1.SetForLabel("eg3", testkit.GeoRule{IP: "198.51.100.77", Country: "NL"})
	defer geo1.Close()

	geo2 := testkit.StartGeoServerWithTracker(testkit.GeoRule{IP: "203.0.113.10", Country: "US"}, tracker)
	geo2.SetForLabel("eg2", testkit.GeoRule{IP: "198.51.100.20", Country: "DE"})
	geo2.SetForLabel("eg3", testkit.GeoRule{IP: "198.51.100.77", Country: "NL"})
	defer geo2.Close()

	b1H, b1P := bridge1.HostPort()
	subYAML := fmt.Sprintf(`
proxies:
  - name: "bridge-1"
    type: socks5
    server: %s
    port: %d
    username: rst-bu
    password: rst-bp
`, b1H, b1P)
	subSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(subYAML))
	}))
	defer subSrv.Close()

	slotPorts := testkit.ReserveLoopbackPorts(t, 2)
	renderCfg := func(s2Exit, s2Country string) string {
		return fmt.Sprintf(`
subscription:
  url: %q
bridges:
  - "bridge-1"
bridge_check:
  url: %q
  interval: "1s"
country_check:
  interval: "200ms"
  services:
    - %q
    - %q
slots:
  - name: "slot-1"
    port: %d
    exit_proxy: %q
    country: "US"
  - name: "slot-2"
    port: %d
    exit_proxy: %q
    country: %q
`, subSrv.URL+"/sub-restart-secret", healthSrv.URL+"/health", geo1.URL()+"/g1", geo2.URL()+"/g2",
			slotPorts[0], fmt.Sprintf("socks5://rst-e1u:rst-e1p@%s", eg1.Addr()),
			slotPorts[1], s2Exit, s2Country)
	}

	workDir := t.TempDir()
	cfgPath := filepath.Join(workDir, "config.yaml")
	if err := os.WriteFile(cfgPath, []byte(renderCfg(fmt.Sprintf("http://rst-e2u:rst-e2p@%s", eg2.Addr()), "DE")), 0o600); err != nil {
		t.Fatal(err)
	}
	stateDir := filepath.Join(workDir, "state")

	cmd := exec.Command(bin, "run", "--config", cfgPath, "--state-dir", stateDir, "--mihomo-bin", mihomoBin)
	outBuf := &syncBuffer{}
	cmd.Stdout = outBuf
	cmd.Stderr = outBuf
	if err := cmd.Start(); err != nil {
		t.Fatalf("start proxy-bridge: %v", err)
	}
	waitDone := make(chan error, 1)
	go func() { waitDone <- cmd.Wait() }()
	t.Cleanup(func() {
		if runtime.GOOS != "windows" && cmd.Process != nil {
			_ = cmd.Process.Signal(os.Interrupt)
		} else if cmd.Process != nil {
			_ = cmd.Process.Kill()
		}
		select {
		case <-waitDone:
		case <-time.After(5 * time.Second):
			if cmd.Process != nil {
				_ = cmd.Process.Kill()
			}
			<-waitDone
		}
	})

	waitReadyLog(t, waitDone, outBuf)
	for _, p := range slotPorts {
		waitPortReady(t, fmt.Sprintf("127.0.0.1:%d", p), waitDone, outBuf)
	}
	waitSlotsUnlocked(t, stateDir, []string{"slot-1", "slot-2"}, outBuf)

	stBefore, _ := runStatusJSON(t, bin, stateDir)
	if stBefore.PID <= 0 || stBefore.MihomoPID <= 0 {
		t.Fatalf("invalid PIDs before restart: %+v", stBefore)
	}

	// Update config for slot-2 before invoking restart so we also verify full config/subscription reload on restart.
	if err := os.WriteFile(cfgPath, []byte(renderCfg(fmt.Sprintf("socks5://rst-e3u:rst-e3p@%s", eg3.Addr()), "NL")), 0o600); err != nil {
		t.Fatal(err)
	}

	restartOut, err := exec.Command(bin, "restart", "--config", cfgPath, "--state-dir", stateDir).CombinedOutput()
	if err != nil {
		t.Fatalf("restart failed: %v\noutput:\n%s\nlogs:\n%s", err, string(restartOut), outBuf.String())
	}
	if !strings.Contains(string(restartOut), "service restarted") {
		t.Fatalf("unexpected restart output: %q", string(restartOut))
	}

	// Outer proxy-bridge run process must remain alive; child Mihomo PID must change.
	select {
	case exitErr := <-waitDone:
		t.Fatalf("outer proxy-bridge process exited during restart: %v\nlogs:\n%s", exitErr, outBuf.String())
	default:
	}

	stAfter, rawAfter := runStatusJSON(t, bin, stateDir)
	if stAfter.PID != stBefore.PID {
		t.Fatalf("outer daemon PID changed across restart: before=%d after=%d", stBefore.PID, stAfter.PID)
	}
	if stAfter.MihomoPID <= 0 || stAfter.MihomoPID == stBefore.MihomoPID {
		t.Fatalf("expected new proxy-bridge-mihomo PID after restart: before=%d after=%d", stBefore.MihomoPID, stAfter.MihomoPID)
	}
	if len(stAfter.Slots) != 2 || !stAfter.Slots[0].GateOpen || !stAfter.Slots[1].GateOpen {
		t.Fatalf("expected both slots open immediately after restart, got: %s", rawAfter)
	}
	if stAfter.Slots[1].ExpectedCountry != "NL" || stAfter.Slots[1].ExitIP != "198.51.100.77" {
		t.Fatalf("slot-2 did not pick up updated config on restart: %+v", stAfter.Slots[1])
	}

	// Verify both slots pass HTTP traffic after restart.
	for _, p := range slotPorts {
		if body, code, err := httpGetViaSlot(fmt.Sprintf("127.0.0.1:%d", p), targetSrv.URL); err != nil || code != http.StatusOK || body != "RESTART_OK" {
			t.Fatalf("slot port %d failed after restart: code=%d body=%q err=%v", p, code, body, err)
		}
	}

	// Verify zero secret leaks across restart output, status, logs, and event log.
	rawLogBytes, _ := os.ReadFile(filepath.Join(stateDir, "proxy-bridge.log"))
	for _, secret := range []string{"sub-restart-secret", "rst-bu", "rst-bp", "rst-e1u", "rst-e1p", "rst-e2u", "rst-e2p", "rst-e3u", "rst-e3p"} {
		for label, text := range map[string]string{
			"restart_out": string(restartOut),
			"status_json": rawAfter,
			"daemon_logs": outBuf.String(),
			"event_log":   string(rawLogBytes),
		} {
			if strings.Contains(text, secret) {
				t.Fatalf("secret %q leaked in %s:\n%s", secret, label, text)
			}
		}
	}
}

func TestZeroSecretLeaksAcrossErrorsAndCLICommands(t *testing.T) {
	bin := buildProxyBridgeBinary(t, "")
	workDir := t.TempDir()

	secrets := []string{
		"sub-secret-leak-check",
		"sub-query-secret-999",
		"exit-user-leak",
		"exit-pass-leak",
		"bridge-user-leak",
		"bridge-pass-leak",
	}
	assertNoLeaks := func(label string, out []byte) {
		t.Helper()
		s := string(out)
		for _, sec := range secrets {
			if strings.Contains(s, sec) {
				t.Fatalf("secret %q leaked in %s:\n%s", sec, label, s)
			}
		}
	}

	// 1. Malformed YAML config error in check & install.
	malformedCfg := filepath.Join(workDir, "malformed.yaml")
	malformedBody := `
subscription:
  url: "https://example.com/sub-secret-leak-check?token=sub-query-secret-999"
slots:
  - name: "slot-1"
    port: "not-a-number"
    exit_proxy: "socks5://exit-user-leak:exit-pass-leak@127.0.0.1:31001"
    country: "US"
`
	if err := os.WriteFile(malformedCfg, []byte(malformedBody), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command(bin, "check", "--config", malformedCfg).CombinedOutput(); err == nil {
		t.Fatalf("expected check to fail on malformed YAML")
	} else {
		assertNoLeaks("check_malformed", out)
	}
	if out, err := exec.Command(bin, "install", "--config", malformedCfg, "--state-dir", filepath.Join(workDir, "inst-state")).CombinedOutput(); err == nil {
		t.Fatalf("expected install to fail on malformed YAML")
	} else {
		assertNoLeaks("install_malformed", out)
	}

	// 2. Network error on subscription fetch in run.
	subErrSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	subErrSrv.Close() // closed immediately -> connection refused network error

	netErrCfg := filepath.Join(workDir, "neterr.yaml")
	netErrBody := fmt.Sprintf(`
subscription:
  url: %q
bridges:
  - "b1"
slots:
  - name: "slot-1"
    port: %d
    exit_proxy: "socks5://exit-user-leak:exit-pass-leak@127.0.0.1:31001"
    country: "US"
`, subErrSrv.URL+"/sub-secret-leak-check?token=sub-query-secret-999", testkit.ReserveLoopbackPorts(t, 1)[0])
	if err := os.WriteFile(netErrCfg, []byte(netErrBody), 0o600); err != nil {
		t.Fatal(err)
	}
	netState := filepath.Join(workDir, "net-state")
	if out, err := exec.Command(bin, "run", "--config", netErrCfg, "--state-dir", netState).CombinedOutput(); err == nil {
		t.Fatalf("expected run to fail when subscription server is unreachable")
	} else {
		assertNoLeaks("run_network_err", out)
		if logData, rerr := os.ReadFile(filepath.Join(netState, "proxy-bridge.log")); rerr == nil {
			assertNoLeaks("run_network_err_log", logData)
		}
	}

	// 3. status, restart, & update-subscription errors when daemon is not running (even with --config containing secrets).
	if out, err := exec.Command(bin, "status", "--config", netErrCfg, "--state-dir", netState).CombinedOutput(); err == nil {
		t.Fatalf("expected status to fail when daemon is not running")
	} else {
		assertNoLeaks("status_not_running", out)
	}
	if out, err := exec.Command(bin, "restart", "--config", netErrCfg, "--state-dir", netState).CombinedOutput(); err == nil {
		t.Fatalf("expected restart to fail when daemon is not running")
	} else {
		assertNoLeaks("restart_not_running", out)
	}
	if out, err := exec.Command(bin, "update-subscription", "--config", netErrCfg, "--state-dir", netState).CombinedOutput(); err == nil {
		t.Fatalf("expected update-subscription to fail when daemon is not running")
	} else {
		assertNoLeaks("update_subscription_not_running", out)
	}

	// 4. Mihomo child crash echoing credentials/secrets must be scrubbed from both stderr and proxy-bridge.log.
	crashDir := t.TempDir()
	crashSrc := filepath.Join(crashDir, "main.go")
	crashCode := `package main
import (
	"fmt"
	"os"
)
func main() {
	for _, a := range os.Args[1:] {
		if a == "-t" {
			os.Exit(0)
		}
	}
	fmt.Fprintln(os.Stderr, "fatal dial socks5://exit-user-leak:exit-pass-leak@127.0.0.1:31001 via bridge-user-leak:bridge-pass-leak Bearer leak-token-123")
	os.Exit(1)
}
`
	if err := os.WriteFile(crashSrc, []byte(crashCode), 0o600); err != nil {
		t.Fatal(err)
	}
	crashBin := filepath.Join(crashDir, "proxy-bridge-mihomo")
	if runtime.GOOS == "windows" {
		crashBin += ".exe"
	}
	if out, err := exec.Command("go", "build", "-o", crashBin, crashSrc).CombinedOutput(); err != nil {
		t.Fatalf("build crash helper: %v\n%s", err, string(out))
	}

	okSubSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("proxies:\n  - name: b1\n    type: socks5\n    server: 127.0.0.1\n    port: 1080\n    username: bridge-user-leak\n    password: bridge-pass-leak\n"))
	}))
	defer okSubSrv.Close()

	crashCfg := filepath.Join(workDir, "crash.yaml")
	crashBody := fmt.Sprintf(`
subscription:
  url: %q
bridges:
  - "b1"
slots:
  - name: "slot-1"
    port: %d
    exit_proxy: "socks5://exit-user-leak:exit-pass-leak@127.0.0.1:31001"
    country: "US"
`, okSubSrv.URL+"/sub-secret-leak-check?token=sub-query-secret-999", testkit.ReserveLoopbackPorts(t, 1)[0])
	if err := os.WriteFile(crashCfg, []byte(crashBody), 0o600); err != nil {
		t.Fatal(err)
	}
	crashState := filepath.Join(workDir, "crash-state")
	if out, err := exec.Command(bin, "run", "--config", crashCfg, "--state-dir", crashState, "--mihomo-bin", crashBin).CombinedOutput(); err == nil {
		t.Fatalf("expected run to fail on mihomo crash")
	} else {
		assertNoLeaks("run_mihomo_crash", out)
		if strings.Contains(string(out), "leak-token-123") {
			t.Fatalf("bearer token leaked in mihomo crash output:\n%s", string(out))
		}
		if logData, rerr := os.ReadFile(filepath.Join(crashState, "proxy-bridge.log")); rerr == nil {
			assertNoLeaks("run_mihomo_crash_log", logData)
			if strings.Contains(string(logData), "leak-token-123") {
				t.Fatalf("bearer token leaked in proxy-bridge.log:\n%s", string(logData))
			}
		}
	}
}
