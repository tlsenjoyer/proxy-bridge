package e2e_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/tlsenjoyer/proxy-bridge/internal/testkit"
)

type logEvent struct {
	Time            string `json:"time"`
	Event           string `json:"event"`
	Slot            string `json:"slot"`
	ExpectedCountry string `json:"expected_country"`
	Gate            string `json:"gate"`
	EgressIP        string `json:"egress_ip"`
	Reason          string `json:"reason"`
	Services        []struct {
		Service string `json:"service"`
		IP      string `json:"ip"`
		Country string `json:"country"`
		Error   string `json:"error"`
	} `json:"services"`
}

func startProxyBridgeWithState(t *testing.T, cfgYAML string, slotPorts []int) (stateDir string, logs *syncBuffer) {
	t.Helper()
	bin := buildProxyBridgeBinary(t, "")
	mihomoBin := findMihomoBinary(t)

	workDir := t.TempDir()
	cfgPath := filepath.Join(workDir, "config.yaml")
	if err := os.WriteFile(cfgPath, []byte(cfgYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	stateDir = filepath.Join(workDir, "state")

	ctx, cancel := context.WithCancel(context.Background())
	cmd := exec.CommandContext(ctx, bin, "run", "--config", cfgPath, "--state-dir", stateDir, "--mihomo-bin", mihomoBin)
	outBuf := &syncBuffer{}
	cmd.Stdout = outBuf
	cmd.Stderr = outBuf
	if err := cmd.Start(); err != nil {
		cancel()
		t.Fatalf("start proxy-bridge: %v", err)
	}
	waitDone := make(chan error, 1)
	go func() { waitDone <- cmd.Wait() }()

	t.Cleanup(func() {
		if runtime.GOOS != "windows" && cmd.Process != nil {
			_ = cmd.Process.Signal(os.Interrupt)
		} else {
			cancel()
		}
		select {
		case <-waitDone:
		case <-time.After(5 * time.Second):
			cancel()
			<-waitDone
		}
	})

	waitReadyLog(t, waitDone, outBuf)
	for _, p := range slotPorts {
		waitPortReady(t, fmt.Sprintf("127.0.0.1:%d", p), waitDone, outBuf)
	}
	return stateDir, outBuf
}

func readLogEvents(t *testing.T, stateDir string) []logEvent {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(stateDir, "proxy-bridge.log"))
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		t.Fatalf("read proxy-bridge.log: %v", err)
	}
	var events []logEvent
	for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		var ev logEvent
		if err := json.Unmarshal([]byte(line), &ev); err != nil {
			t.Fatalf("invalid json line in proxy-bridge.log: %v\nline=%s", err, line)
		}
		events = append(events, ev)
	}
	return events
}

func TestCountryGateDelaysClientTrafficUntilFirstCheckCompletes(t *testing.T) {
	targetSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("TARGET_OK"))
	}))
	defer targetSrv.Close()

	healthSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer healthSrv.Close()

	bridge, err := testkit.StartSOCKS5Proxy("bu", "bp")
	if err != nil {
		t.Fatal(err)
	}
	defer bridge.Close()
	bH, bP := bridge.HostPort()

	egress, err := testkit.StartSOCKS5Proxy("eu", "ep")
	if err != nil {
		t.Fatal(err)
	}
	defer egress.Close()

	geo1 := testkit.StartGeoServer(testkit.GeoRule{IP: "203.0.113.10", Country: "US"})
	defer geo1.Close()
	geo2 := testkit.StartGeoServer(testkit.GeoRule{IP: "203.0.113.10", Country: "US"})
	defer geo2.Close()

	// Hold first geo check open until we verify client traffic is rejected.
	geo1.Hold()
	geo2.Hold()

	subYAML := fmt.Sprintf(`
proxies:
  - name: "b1"
    type: socks5
    server: %s
    port: %d
    username: bu
    password: bp
`, bH, bP)
	subSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(subYAML))
	}))
	defer subSrv.Close()

	slotPorts := reserveFreeLoopbackPorts(t, 1)
	cfgYAML := fmt.Sprintf(`
subscription:
  url: %q
bridges:
  - "b1"
bridge_check:
  url: %q
  interval: "1s"
country_check:
  interval: "500ms"
  services:
    - %q
    - %q
slots:
  - name: "slot-1"
    port: %d
    egress: %q
    country: "US"
`, subSrv.URL+"/sub-secret", healthSrv.URL+"/health", geo1.URL()+"/geo1", geo2.URL()+"/geo2",
		slotPorts[0], fmt.Sprintf("socks5://eu:ep@%s", egress.Addr()))

	stateDir, logs := startProxyBridgeWithState(t, cfgYAML, slotPorts)
	slotAddr := fmt.Sprintf("127.0.0.1:%d", slotPorts[0])

	// Wait until both geo servers are actively holding the startup probe.
	waitCondition(t, 5*time.Second, func() bool {
		return geo1.WaitingCount() >= 1 && geo2.WaitingCount() >= 1
	}, fmt.Sprintf("expected startup probe to reach both geo servers via internal-probe; logs:\n%s", logs.String()))

	// While first check is still pending, client HTTP and SOCKS5 requests MUST be rejected.
	if body, code, err := httpGetViaSlot(slotAddr, targetSrv.URL); err == nil && code == http.StatusOK {
		t.Fatalf("expected HTTP rejected while first country check is pending, got 200 (%q)", body)
	}
	targetURL, _ := url.Parse(targetSrv.URL)
	if _, s5Code, s5Err := socks5GetViaSlot(slotAddr, targetURL.Hostname(), 80, targetURL.Host, "/"); s5Err == nil && s5Code == http.StatusOK {
		t.Fatalf("expected SOCKS5 rejected while first country check is pending, got 200")
	}

	// Release geo servers -> slot should unlock and serve client traffic.
	geo1.ReleaseHold()
	geo2.ReleaseHold()

	waitCondition(t, 5*time.Second, func() bool {
		body, code, err := httpGetViaSlot(slotAddr, targetSrv.URL)
		return err == nil && code == http.StatusOK && body == "TARGET_OK"
	}, fmt.Sprintf("expected slot-1 to unlock once geo check completed; logs:\n%s", logs.String()))

	// Verify unlock event recorded in proxy-bridge.log with timestamp, IP, and both services.
	waitCondition(t, 3*time.Second, func() bool {
		events := readLogEvents(t, stateDir)
		for _, ev := range events {
			if ev.Event == "slot_unlocked" && ev.Slot == "slot-1" && ev.EgressIP == "203.0.113.10" && len(ev.Services) == 2 {
				return true
			}
		}
		return false
	}, fmt.Sprintf("expected slot_unlocked event in proxy-bridge.log, got %+v", readLogEvents(t, stateDir)))
}

func TestCountryGateDecisionTableProbeRoutingAutoUnlockAndLogs(t *testing.T) {
	targetSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("OK"))
	}))
	defer targetSrv.Close()
	targetURL, _ := url.Parse(targetSrv.URL)

	healthSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer healthSrv.Close()

	bridge, err := testkit.StartSOCKS5Proxy("bu-secret", "bp-secret")
	if err != nil {
		t.Fatal(err)
	}
	defer bridge.Close()
	bH, bP := bridge.HostPort()

	egress, err := testkit.StartSOCKS5Proxy("eu-secret", "ep-secret")
	if err != nil {
		t.Fatal(err)
	}
	defer egress.Close()

	// Row 1: both confirm expected country (US, US)
	geo1 := testkit.StartGeoServer(testkit.GeoRule{IP: "203.0.113.50", Country: "US"})
	defer geo1.Close()
	geo2 := testkit.StartGeoServer(testkit.GeoRule{IP: "203.0.113.50", Country: "US"})
	defer geo2.Close()

	subYAML := fmt.Sprintf(`
proxies:
  - name: "b1"
    type: socks5
    server: %s
    port: %d
    username: bu-secret
    password: bp-secret
`, bH, bP)
	subSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(subYAML))
	}))
	defer subSrv.Close()

	slotPorts := reserveFreeLoopbackPorts(t, 1)
	cfgYAML := fmt.Sprintf(`
subscription:
  url: %q
bridges:
  - "b1"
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
    egress: %q
    country: "US"
`, subSrv.URL+"/top-secret-sub-url", healthSrv.URL+"/health", geo1.URL()+"/g1", geo2.URL()+"/g2",
		slotPorts[0], fmt.Sprintf("socks5://eu-secret:ep-secret@%s", egress.Addr()))

	stateDir, logs := startProxyBridgeWithState(t, cfgYAML, slotPorts)
	slotAddr := fmt.Sprintf("127.0.0.1:%d", slotPorts[0])

	waitSlotsUnlocked(t, stateDir, []string{"slot-1"}, logs)

	// Verify checks traversed bridge -> egress -> geo1 & geo2.
	if bridge.ConnectCount.Load() < 2 || egress.ConnectCount.Load() < 2 || geo1.RequestCount.Load() < 1 || geo2.RequestCount.Load() < 1 {
		t.Fatalf("expected probes to traverse bridge->egress->geo; bridge=%d egress=%d geo1=%d geo2=%d",
			bridge.ConnectCount.Load(), egress.ConnectCount.Load(), geo1.RequestCount.Load(), geo2.RequestCount.Load())
	}

	// Row 1 open: HTTP and SOCKS5 succeed.
	if body, code, err := httpGetViaSlot(slotAddr, targetSrv.URL); err != nil || code != http.StatusOK || body != "OK" {
		t.Fatalf("row 1 HTTP failed: code=%d body=%q err=%v", code, body, err)
	}
	if body, code, err := socks5GetViaSlot(slotAddr, targetURL.Hostname(), portInt(t, targetURL), targetURL.Host, "/"); err != nil || code != http.StatusOK || body != "OK" {
		t.Fatalf("row 1 SOCKS5 failed: code=%d body=%q err=%v", code, body, err)
	}

	// Row 2: 1 confirms (query/countryCode lowercase) + 1 unavailable (503) -> stays open.
	geo1.SetDefault(testkit.GeoRule{RawBody: `{"query":"203.0.113.51","countryCode":"us"}`})
	geo2.SetDefault(testkit.GeoRule{StatusCode: http.StatusServiceUnavailable})
	waitCondition(t, 3*time.Second, func() bool {
		return geo1.RequestCount.Load() >= 3 && geo2.RequestCount.Load() >= 3
	}, "expected periodic geo checks to continue")
	if body, code, err := httpGetViaSlot(slotAddr, targetSrv.URL); err != nil || code != http.StatusOK || body != "OK" {
		t.Fatalf("row 2 (1 match + 1 unavailable) should keep slot open: code=%d body=%q err=%v", code, body, err)
	}

	// Row 3: 1 wrong country (DE via country_code) + 1 unavailable (503) -> blocks slot.
	geo1.SetDefault(testkit.GeoRule{RawBody: `{"ip":"198.51.100.99","country_code":"DE"}`})
	geo2.SetDefault(testkit.GeoRule{StatusCode: http.StatusServiceUnavailable})
	waitCondition(t, 5*time.Second, func() bool {
		_, code, err := httpGetViaSlot(slotAddr, targetSrv.URL)
		return err != nil || code != http.StatusOK
	}, fmt.Sprintf("expected row 3 (wrong country + unavailable) to block slot; logs:\n%s", logs.String()))

	// Verify probes CONTINUE traversing bridge -> egress -> geo while slot is blocked!
	bBlockedBefore := bridge.ConnectCount.Load()
	eBlockedBefore := egress.ConnectCount.Load()
	g1BlockedBefore := geo1.RequestCount.Load()
	g2BlockedBefore := geo2.RequestCount.Load()
	waitCondition(t, 3*time.Second, func() bool {
		return geo1.RequestCount.Load() >= g1BlockedBefore+2 &&
			geo2.RequestCount.Load() >= g2BlockedBefore+2 &&
			bridge.ConnectCount.Load() >= bBlockedBefore+2 &&
			egress.ConnectCount.Load() >= eBlockedBefore+2
	}, "expected geo probes to keep routing through bridge->egress while slot is blocked")

	// Row 4: services disagree (US vs DE) -> remains blocked.
	geo1.SetDefault(testkit.GeoRule{IP: "203.0.113.52", Country: "US"})
	geo2.SetDefault(testkit.GeoRule{IP: "203.0.113.52", Country: "DE"})
	g1Disagree := geo1.RequestCount.Load()
	waitCondition(t, 3*time.Second, func() bool {
		return geo1.RequestCount.Load() >= g1Disagree+2
	}, "expected checks during disagreement")
	if _, code, err := httpGetViaSlot(slotAddr, targetSrv.URL); err == nil && code == http.StatusOK {
		t.Fatalf("expected row 4 (service disagreement) to remain blocked")
	}

	// Row 5: neither service determined country (502 + empty JSON) -> remains blocked.
	geo1.SetDefault(testkit.GeoRule{StatusCode: http.StatusBadGateway})
	geo2.SetDefault(testkit.GeoRule{RawBody: `{}`})
	g1None := geo1.RequestCount.Load()
	waitCondition(t, 3*time.Second, func() bool {
		return geo1.RequestCount.Load() >= g1None+2
	}, "expected checks when neither service returns country")
	if _, code, err := httpGetViaSlot(slotAddr, targetSrv.URL); err == nil && code == http.StatusOK {
		t.Fatalf("expected row 5 (neither determined country) to remain blocked")
	}

	// Auto-unlock: restore expected country (US) without restarting service.
	geo1.SetDefault(testkit.GeoRule{IP: "203.0.113.53", Country: "US"})
	geo2.SetDefault(testkit.GeoRule{IP: "203.0.113.53", Country: "US"})

	waitCondition(t, 5*time.Second, func() bool {
		body, code, err := httpGetViaSlot(slotAddr, targetSrv.URL)
		return err == nil && code == http.StatusOK && body == "OK"
	}, fmt.Sprintf("expected slot-1 to auto-unlock once expected country returned; logs:\n%s", logs.String()))

	if body, code, err := socks5GetViaSlot(slotAddr, targetURL.Hostname(), portInt(t, targetURL), targetURL.Host, "/"); err != nil || code != http.StatusOK || body != "OK" {
		t.Fatalf("SOCKS5 after auto-unlock failed: code=%d body=%q err=%v", code, body, err)
	}

	// Verify proxy-bridge.log permissions and contents.
	logPath := filepath.Join(stateDir, "proxy-bridge.log")
	if runtime.GOOS != "windows" {
		info, err := os.Stat(logPath)
		if err != nil {
			t.Fatalf("stat proxy-bridge.log: %v", err)
		}
		if info.Mode().Perm() != 0o600 {
			t.Fatalf("proxy-bridge.log perm = %04o, want 0600", info.Mode().Perm())
		}
	}

	rawLogBytes, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatalf("read proxy-bridge.log: %v", err)
	}
	rawLog := string(rawLogBytes)
	for _, secret := range []string{"bu-secret", "bp-secret", "eu-secret", "ep-secret", "top-secret-sub-url"} {
		if strings.Contains(rawLog, secret) || strings.Contains(logs.String(), secret) {
			t.Fatalf("leaked secret %q in logs", secret)
		}
	}

	events := readLogEvents(t, stateDir)
	var sawUnlockInit, sawBlockMismatch, sawReunlock bool
	for _, ev := range events {
		if _, err := time.Parse(time.RFC3339Nano, ev.Time); err != nil {
			t.Fatalf("invalid timestamp %q in proxy-bridge.log: %v", ev.Time, err)
		}
		if len(ev.Services) != 2 {
			t.Fatalf("expected 2 service answers in log event %+v", ev)
		}
		if ev.Event == "slot_unlocked" && ev.EgressIP == "203.0.113.50" {
			sawUnlockInit = true
		}
		if ev.Event == "slot_blocked" && ev.EgressIP == "198.51.100.99" && ev.Services[0].Country == "DE" && ev.Services[1].Error != "" {
			sawBlockMismatch = true
		}
		if ev.Event == "slot_unlocked" && ev.EgressIP == "203.0.113.53" && ev.Services[0].Country == "US" && ev.Services[1].Country == "US" {
			sawReunlock = true
		}
	}
	if !sawUnlockInit || !sawBlockMismatch || !sawReunlock {
		t.Fatalf("missing expected log transitions (init=%v block=%v reunlock=%v); events:\n%s",
			sawUnlockInit, sawBlockMismatch, sawReunlock, rawLog)
	}
}

func TestCountryGateDisconnectsActiveSlotWithoutInterruptingSiblingSlot(t *testing.T) {
	// Long-lived TCP echo server
	echoLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer echoLn.Close()
	go func() {
		for {
			c, err := echoLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				buf := make([]byte, 4096)
				for {
					n, err := conn.Read(buf)
					if n > 0 {
						if _, werr := conn.Write(buf[:n]); werr != nil {
							return
						}
					}
					if err != nil {
						return
					}
				}
			}(c)
		}
	}()
	echoAddr := echoLn.Addr().(*net.TCPAddr)

	targetSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("HTTP_OK"))
	}))
	defer targetSrv.Close()

	healthSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer healthSrv.Close()

	bridge, err := testkit.StartSOCKS5Proxy("bu", "bp")
	if err != nil {
		t.Fatal(err)
	}
	defer bridge.Close()
	bH, bP := bridge.HostPort()

	tracker := testkit.NewEgressTracker()
	eg1, err := testkit.StartHTTPProxy("e1u", "e1p", false)
	if err != nil {
		t.Fatal(err)
	}
	eg1.Label = "eg1"
	eg1.Tracker = tracker
	defer eg1.Close()

	eg2, err := testkit.StartHTTPProxy("e2u", "e2p", false)
	if err != nil {
		t.Fatal(err)
	}
	eg2.Label = "eg2"
	eg2.Tracker = tracker
	defer eg2.Close()

	geo1 := testkit.StartGeoServerWithTracker(testkit.GeoRule{IP: "203.0.113.1", Country: "US"}, tracker)
	geo1.SetForLabel("eg1", testkit.GeoRule{IP: "203.0.113.1", Country: "US"})
	geo1.SetForLabel("eg2", testkit.GeoRule{IP: "203.0.113.2", Country: "US"})
	defer geo1.Close()

	geo2 := testkit.StartGeoServerWithTracker(testkit.GeoRule{IP: "203.0.113.1", Country: "US"}, tracker)
	geo2.SetForLabel("eg1", testkit.GeoRule{IP: "203.0.113.1", Country: "US"})
	geo2.SetForLabel("eg2", testkit.GeoRule{IP: "203.0.113.2", Country: "US"})
	defer geo2.Close()

	subYAML := fmt.Sprintf(`
proxies:
  - name: "b1"
    type: socks5
    server: %s
    port: %d
    username: bu
    password: bp
`, bH, bP)
	subSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(subYAML))
	}))
	defer subSrv.Close()

	slotPorts := reserveFreeLoopbackPorts(t, 2)
	cfgYAML := fmt.Sprintf(`
subscription:
  url: %q
bridges:
  - "b1"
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
    egress: %q
    country: "US"
  - name: "slot-2"
    port: %d
    egress: %q
    country: "US"
`, subSrv.URL+"/sub", healthSrv.URL+"/health", geo1.URL()+"/g1", geo2.URL()+"/g2",
		slotPorts[0], fmt.Sprintf("http://e1u:e1p@%s", eg1.Addr()),
		slotPorts[1], fmt.Sprintf("http://e2u:e2p@%s", eg2.Addr()))

	stateDir, logs := startProxyBridgeWithState(t, cfgYAML, slotPorts)
	waitSlotsUnlocked(t, stateDir, []string{"slot-1", "slot-2"}, logs)

	slot1Addr := fmt.Sprintf("127.0.0.1:%d", slotPorts[0])
	slot2Addr := fmt.Sprintf("127.0.0.1:%d", slotPorts[1])

	// Open long-lived SOCKS5 TCP connections on both slots.
	conn1, err := testkit.DialThroughSOCKS5(slot1Addr, echoAddr.IP.String(), echoAddr.Port)
	if err != nil {
		t.Fatalf("dial slot-1 echo: %v", err)
	}
	defer conn1.Close()

	conn2, err := testkit.DialThroughSOCKS5(slot2Addr, echoAddr.IP.String(), echoAddr.Port)
	if err != nil {
		t.Fatalf("dial slot-2 echo: %v", err)
	}
	defer conn2.Close()

	assertEchoStream(t, conn1, "slot1-open")
	assertEchoStream(t, conn2, "slot2-open")

	// Switch only eg1's geo answer on geo1 to DE; eg2 stays US on both geo servers.
	geo1.SetForLabel("eg1", testkit.GeoRule{IP: "203.0.113.1", Country: "DE"})

	// Wait for slot_blocked event on slot-1.
	waitCondition(t, 5*time.Second, func() bool {
		for _, ev := range readLogEvents(t, stateDir) {
			if ev.Event == "slot_blocked" && ev.Slot == "slot-1" {
				return true
			}
		}
		return false
	}, fmt.Sprintf("expected slot-1 to block after country mismatch; logs:\n%s", logs.String()))

	// Existing open connection on slot-1 MUST be dropped (EOF/reset).
	_ = conn1.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 32)
	if _, err := conn1.Read(buf); err == nil {
		t.Fatalf("expected active connection on blocked slot-1 to be closed")
	}

	// New requests on slot-1 must be rejected.
	if _, code, err := httpGetViaSlot(slot1Addr, targetSrv.URL); err == nil && code == http.StatusOK {
		t.Fatalf("expected new requests on blocked slot-1 to fail")
	}

	// Sibling slot-2 active connection MUST continue streaming uninterrupted, and new requests succeed.
	assertEchoStream(t, conn2, "slot2-uninterrupted")
	if body, code, err := httpGetViaSlot(slot2Addr, targetSrv.URL); err != nil || code != http.StatusOK || body != "HTTP_OK" {
		t.Fatalf("sibling slot-2 failed while slot-1 blocked: code=%d body=%q err=%v", code, body, err)
	}

	// Restore eg1 back to US -> slot-1 auto-unlocks.
	geo1.SetForLabel("eg1", testkit.GeoRule{IP: "203.0.113.1", Country: "US"})
	waitCondition(t, 5*time.Second, func() bool {
		body, code, err := httpGetViaSlot(slot1Addr, targetSrv.URL)
		return err == nil && code == http.StatusOK && body == "HTTP_OK"
	}, fmt.Sprintf("expected slot-1 to auto-unlock when eg1 returned to US; logs:\n%s", logs.String()))
}

func portInt(t *testing.T, u *url.URL) int {
	t.Helper()
	_, p, err := net.SplitHostPort(u.Host)
	if err != nil {
		t.Fatal(err)
	}
	var port int
	if _, err := fmt.Sscanf(p, "%d", &port); err != nil {
		t.Fatal(err)
	}
	return port
}

func assertEchoStream(t *testing.T, c net.Conn, msg string) {
	t.Helper()
	_ = c.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := c.Write([]byte(msg)); err != nil {
		t.Fatalf("write %q: %v", msg, err)
	}
	got := make([]byte, len(msg))
	off := 0
	for off < len(msg) {
		n, err := c.Read(got[off:])
		if err != nil {
			t.Fatalf("read %q: %v", msg, err)
		}
		off += n
	}
	if string(got) != msg {
		t.Fatalf("echo = %q, want %q", string(got), msg)
	}
}
