package e2e_test

import (
	"context"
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
	"sync/atomic"
	"testing"
	"time"

	"github.com/tlsenjoyer/proxy-bridge/internal/testkit"
)

func startManagedProxyBridge(t *testing.T, bin, mihomoBin, cfgPath, stateDir string, waitPorts []int) (*syncBuffer, <-chan error, func()) {
	t.Helper()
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

	stop := func() {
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
	}
	t.Cleanup(stop)

	waitReadyLog(t, waitDone, outBuf)
	for _, p := range waitPorts {
		waitPortReady(t, fmt.Sprintf("127.0.0.1:%d", p), waitDone, outBuf)
	}
	return outBuf, waitDone, stop
}

func writeConfigAtomic(t *testing.T, cfgPath string, data string) {
	t.Helper()
	dir := filepath.Dir(cfgPath)
	tmp, err := os.CreateTemp(dir, ".syncthing-test-*.tmp")
	if err != nil {
		t.Fatalf("create temp config: %v", err)
	}
	tmpPath := tmp.Name()
	if _, err := tmp.WriteString(data); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
		t.Fatalf("write temp config: %v", err)
	}
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
		t.Fatalf("chmod temp config: %v", err)
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpPath)
		t.Fatalf("close temp config: %v", err)
	}
	if err := os.Rename(tmpPath, cfgPath); err != nil {
		_ = os.Remove(tmpPath)
		t.Fatalf("rename temp config: %v", err)
	}
}

func TestHotReloadAtomicReplacePreservesUnchangedStreamAndBlocksModifiedAddedSlotsWhileGeoDelayed(t *testing.T) {
	bin := buildProxyBridgeBinary(t, "")
	mihomoBin := findMihomoBinary(t)
	echoAddr := startEchoServer(t)

	targetSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("HOT_RELOAD_OK"))
	}))
	defer targetSrv.Close()
	targetURL, _ := url.Parse(targetSrv.URL)

	healthSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer healthSrv.Close()

	bridge1, err := testkit.StartSOCKS5Proxy("hr-b1u", "hr-b1p")
	if err != nil {
		t.Fatal(err)
	}
	defer bridge1.Close()

	tracker := testkit.NewExitTracker()
	egA, err := testkit.StartSOCKS5Proxy("hr-eau", "hr-eap")
	if err != nil {
		t.Fatal(err)
	}
	egA.Label = "egA"
	egA.Tracker = tracker
	defer egA.Close()

	egB1, err := testkit.StartSOCKS5Proxy("hr-eb1u", "hr-eb1p")
	if err != nil {
		t.Fatal(err)
	}
	egB1.Label = "egB1"
	egB1.Tracker = tracker
	defer egB1.Close()

	egB2, err := testkit.StartSOCKS5Proxy("hr-eb2u", "hr-eb2p")
	if err != nil {
		t.Fatal(err)
	}
	egB2.Label = "egB2"
	egB2.Tracker = tracker
	defer egB2.Close()

	egC, err := testkit.StartSOCKS5Proxy("hr-ecu", "hr-ecp")
	if err != nil {
		t.Fatal(err)
	}
	egC.Label = "egC"
	egC.Tracker = tracker
	defer egC.Close()

	geo1 := testkit.StartGeoServerWithTracker(testkit.GeoRule{IP: "203.0.113.10", Country: "US"}, tracker)
	defer geo1.Close()
	geo2 := testkit.StartGeoServerWithTracker(testkit.GeoRule{IP: "203.0.113.10", Country: "US"}, tracker)
	defer geo2.Close()
	geo1.SetForLabel("egB2", testkit.GeoRule{IP: "203.0.113.22", Country: "US"})
	geo2.SetForLabel("egB2", testkit.GeoRule{IP: "203.0.113.22", Country: "US"})
	geo1.SetForLabel("egC", testkit.GeoRule{IP: "203.0.113.33", Country: "DE"})
	geo2.SetForLabel("egC", testkit.GeoRule{IP: "203.0.113.33", Country: "DE"})

	b1H, b1P := bridge1.HostPort()
	subYAML := fmt.Sprintf(`proxies:
  - name: "bridge-1"
    type: socks5
    server: %s
    port: %d
    username: hr-b1u
    password: hr-b1p
`, b1H, b1P)
	subSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(subYAML))
	}))
	defer subSrv.Close()

	slotPorts := reserveFreeLoopbackPorts(t, 3)
	cfgV1 := fmt.Sprintf(`
subscription:
  url: %q
bridges:
  - "bridge-1"
bridge_check:
  url: %q
  interval: "1s"
country_check:
  interval: "5m"
  services:
    - %q
    - %q
slots:
  - name: "slot-a"
    port: %d
    exit_proxy: %q
    country: "US"
  - name: "slot-b"
    port: %d
    exit_proxy: %q
    country: "US"
`, subSrv.URL+"/sub", healthSrv.URL+"/health", geo1.URL()+"/g1", geo2.URL()+"/g2",
		slotPorts[0], fmt.Sprintf("socks5://hr-eau:hr-eap@%s", egA.Addr()),
		slotPorts[1], fmt.Sprintf("socks5://hr-eb1u:hr-eb1p@%s", egB1.Addr()))

	workDir := t.TempDir()
	cfgPath := filepath.Join(workDir, "config.yaml")
	stateDir := filepath.Join(workDir, "state")
	if err := os.WriteFile(cfgPath, []byte(cfgV1), 0o600); err != nil {
		t.Fatal(err)
	}

	logs, _, _ := startManagedProxyBridge(t, bin, mihomoBin, cfgPath, stateDir, slotPorts[:2])
	waitSlotsUnlocked(t, stateDir, []string{"slot-a", "slot-b"}, logs)

	slotAAddr := fmt.Sprintf("127.0.0.1:%d", slotPorts[0])
	slotBAddr := fmt.Sprintf("127.0.0.1:%d", slotPorts[1])
	slotCAddr := fmt.Sprintf("127.0.0.1:%d", slotPorts[2])

	// Open persistent streaming TCP echo connections on both slot-a and slot-b before reload.
	connA, err := testkit.DialThroughSOCKS5(slotAAddr, echoAddr.IP.String(), echoAddr.Port)
	if err != nil {
		t.Fatalf("dial slot-a echo: %v", err)
	}
	defer connA.Close()
	assertSOCKS5Echo(t, connA, "sA-before")

	connB, err := testkit.DialThroughSOCKS5(slotBAddr, echoAddr.IP.String(), echoAddr.Port)
	if err != nil {
		t.Fatalf("dial slot-b echo: %v", err)
	}
	defer connB.Close()
	assertSOCKS5Echo(t, connB, "sB-before")

	// Hold geo responses BEFORE atomically replacing config.yaml so slot-b and slot-c checks block mid-flight.
	geo1.Hold()
	geo2.Hold()

	cfgV2 := fmt.Sprintf(`
subscription:
  url: %q
bridges:
  - "bridge-1"
bridge_check:
  url: %q
  interval: "1s"
country_check:
  interval: "5m"
  services:
    - %q
    - %q
slots:
  - name: "slot-a"
    port: %d
    exit_proxy: %q
    country: "US"
  - name: "slot-b"
    port: %d
    exit_proxy: %q
    country: "US"
  - name: "slot-c"
    port: %d
    exit_proxy: %q
    country: "DE"
`, subSrv.URL+"/sub", healthSrv.URL+"/health", geo1.URL()+"/g1", geo2.URL()+"/g2",
		slotPorts[0], fmt.Sprintf("socks5://hr-eau:hr-eap@%s", egA.Addr()),
		slotPorts[1], fmt.Sprintf("socks5://hr-eb2u:hr-eb2p@%s", egB2.Addr()),
		slotPorts[2], fmt.Sprintf("socks5://hr-ecu:hr-ecp@%s", egC.Addr()))

	writeConfigAtomic(t, cfgPath, cfgV2)

	// Wait until reload has been applied and the new slot-b + slot-c probes are waiting on held geo servers.
	waitCondition(t, 10*time.Second, func() bool {
		return strings.Contains(logs.String(), "config reloaded:") &&
			geo1.WaitingCount() >= 2 && geo2.WaitingCount() >= 2
	}, fmt.Sprintf("expected config reload and held geo probes for slot-b/slot-c; logs:\n%s", logs.String()))

	// While geo check is STILL held:
	// 1) Unchanged slot-a's existing TCP stream AND new requests MUST work uninterrupted!
	assertSOCKS5Echo(t, connA, "sA-during-delay")
	if body, code, err := httpGetViaSlot(slotAAddr, targetSrv.URL); err != nil || code != http.StatusOK || body != "HOT_RELOAD_OK" {
		t.Fatalf("unchanged slot-a HTTP failed during reload delay: code=%d body=%q err=%v", code, body, err)
	}

	// 2) Modified slot-b's pre-existing TCP connection MUST be closed immediately.
	_ = connB.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, rerr := connB.Read(make([]byte, 16)); rerr == nil {
		t.Fatalf("expected modified slot-b pre-existing TCP connection to be closed on reload")
	}

	// 3) Modified slot-b and newly added slot-c MUST reject new HTTP and SOCKS5 connections while check is delayed.
	if body, code, err := httpGetViaSlot(slotBAddr, targetSrv.URL); err == nil && code == http.StatusOK {
		t.Fatalf("expected modified slot-b HTTP rejected while geo check pending, got 200 (%q)", body)
	}
	if _, code, err := socks5GetViaSlot(slotBAddr, targetURL.Hostname(), 80, targetURL.Host, "/"); err == nil && code == http.StatusOK {
		t.Fatalf("expected modified slot-b SOCKS5 rejected while geo check pending, got 200")
	}
	if body, code, err := httpGetViaSlot(slotCAddr, targetSrv.URL); err == nil && code == http.StatusOK {
		t.Fatalf("expected added slot-c HTTP rejected while geo check pending, got 200 (%q)", body)
	}
	if _, code, err := socks5GetViaSlot(slotCAddr, targetURL.Hostname(), 80, targetURL.Host, "/"); err == nil && code == http.StatusOK {
		t.Fatalf("expected added slot-c SOCKS5 rejected while geo check pending, got 200")
	}

	// Status must reflect slot-a open and slot-b/slot-c blocked/checking.
	stMid, rawMid := runStatusJSON(t, bin, stateDir)
	if len(stMid.Slots) != 3 || !stMid.Slots[0].GateOpen || stMid.Slots[1].GateOpen || stMid.Slots[2].GateOpen {
		t.Fatalf("unexpected slot states while geo delayed:\n%s", rawMid)
	}

	// Release geo hold -> slot-b (egB2 -> US) and slot-c (egC -> DE) must unlock!
	egB1Before := egB1.ConnectCount.Load()
	egB2Before := egB2.ConnectCount.Load()
	egCBefore := egC.ConnectCount.Load()

	geo1.ReleaseHold()
	geo2.ReleaseHold()

	waitCondition(t, 10*time.Second, func() bool {
		st, _ := runStatusJSON(t, bin, stateDir)
		return len(st.Slots) == 3 && st.Slots[0].GateOpen && st.Slots[1].GateOpen && st.Slots[2].GateOpen
	}, fmt.Sprintf("expected all 3 slots open after geo release; logs:\n%s", logs.String()))

	// Verify slot-b now routes through egB2 (not egB1) and slot-c routes through egC.
	if body, code, err := httpGetViaSlot(slotBAddr, targetSrv.URL); err != nil || code != http.StatusOK || body != "HOT_RELOAD_OK" {
		t.Fatalf("slot-b HTTP failed after unlock: code=%d body=%q err=%v", code, body, err)
	}
	if egB2.ConnectCount.Load() <= egB2Before || egB1.ConnectCount.Load() != egB1Before {
		t.Fatalf("expected slot-b to route via egB2 only: egB1 %d->%d, egB2 %d->%d",
			egB1Before, egB1.ConnectCount.Load(), egB2Before, egB2.ConnectCount.Load())
	}
	if body, code, err := httpGetViaSlot(slotCAddr, targetSrv.URL); err != nil || code != http.StatusOK || body != "HOT_RELOAD_OK" {
		t.Fatalf("slot-c HTTP failed after unlock: code=%d body=%q err=%v", code, body, err)
	}
	if egC.ConnectCount.Load() <= egCBefore {
		t.Fatalf("expected slot-c to route via egC, count=%d->%d", egCBefore, egC.ConnectCount.Load())
	}

	// slot-a's original TCP connection MUST still be alive after everything!
	assertSOCKS5Echo(t, connA, "sA-after-unlock")

	// Also verify modifying expected country on slot-b blocks it on mismatch while keeping slot-a streaming!
	geo1.Hold()
	geo2.Hold()

	cfgV3 := strings.Replace(cfgV2, `country: "US"`+"\n  - name: \"slot-c\"", `country: "FR"`+"\n  - name: \"slot-c\"", 1)
	if cfgV3 == cfgV2 {
		t.Fatalf("failed to construct cfgV3 country update")
	}
	writeConfigAtomic(t, cfgPath, cfgV3)

	waitCondition(t, 10*time.Second, func() bool {
		return geo1.WaitingCount() >= 1 && geo2.WaitingCount() >= 1
	}, fmt.Sprintf("expected fresh probe on slot-b country change; logs:\n%s", logs.String()))

	assertSOCKS5Echo(t, connA, "sA-during-country-change")
	if _, code, err := httpGetViaSlot(slotBAddr, targetSrv.URL); err == nil && code == http.StatusOK {
		t.Fatalf("expected slot-b rejected while country change check is pending")
	}

	geo1.ReleaseHold()
	geo2.ReleaseHold()

	waitCondition(t, 10*time.Second, func() bool {
		st, _ := runStatusJSON(t, bin, stateDir)
		return len(st.Slots) == 3 && st.Slots[1].State == "blocked" && !st.Slots[1].GateOpen &&
			strings.Contains(st.Slots[1].BlockReason, "FR")
	}, fmt.Sprintf("expected slot-b blocked on US != FR mismatch; logs:\n%s", logs.String()))
	assertSOCKS5Echo(t, connA, "sA-still-streaming")
}

func TestHotReloadRemoveSlotUpdateBridgesIntervalAndSubscriptionLive(t *testing.T) {
	bin := buildProxyBridgeBinary(t, "")
	mihomoBin := findMihomoBinary(t)
	echoAddr := startEchoServer(t)

	targetSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("LIVE_SUB_OK"))
	}))
	defer targetSrv.Close()

	healthSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer healthSrv.Close()

	bridge1, err := testkit.StartSOCKS5Proxy("rm-b1u", "rm-b1p")
	if err != nil {
		t.Fatal(err)
	}
	defer bridge1.Close()

	bridge2, err := testkit.StartSOCKS5Proxy("rm-b2u", "rm-b2p")
	if err != nil {
		t.Fatal(err)
	}
	defer bridge2.Close()

	egA, err := testkit.StartSOCKS5Proxy("rm-eau", "rm-eap")
	if err != nil {
		t.Fatal(err)
	}
	defer egA.Close()

	egC, err := testkit.StartSOCKS5Proxy("rm-ecu", "rm-ecp")
	if err != nil {
		t.Fatal(err)
	}
	defer egC.Close()

	geo1 := testkit.StartGeoServer(testkit.GeoRule{IP: "203.0.113.10", Country: "US"})
	defer geo1.Close()
	geo2 := testkit.StartGeoServer(testkit.GeoRule{IP: "203.0.113.10", Country: "US"})
	defer geo2.Close()

	b1H, b1P := bridge1.HostPort()
	b2H, b2P := bridge2.HostPort()
	subV1 := fmt.Sprintf(`proxies:
  - name: "bridge-1"
    type: socks5
    server: %s
    port: %d
    username: rm-b1u
    password: rm-b1p
`, b1H, b1P)
	subV2 := fmt.Sprintf(`proxies:
  - name: "bridge-2"
    type: socks5
    server: %s
    port: %d
    username: rm-b2u
    password: rm-b2p
`, b2H, b2P)

	subSrv1 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(subV1))
	}))
	defer subSrv1.Close()

	var failSub2 atomic.Bool
	subSrv2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if failSub2.Load() {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		_, _ = w.Write([]byte(subV2))
	}))
	defer subSrv2.Close()

	slotPorts := reserveFreeLoopbackPorts(t, 2)
	cfgV1 := fmt.Sprintf(`
subscription:
  url: %q
  refresh_interval: "1h"
bridges:
  - "bridge-1"
bridge_check:
  url: %q
  interval: "1s"
country_check:
  interval: "10m"
  services:
    - %q
    - %q
slots:
  - name: "slot-a"
    port: %d
    exit_proxy: %q
    country: "US"
  - name: "slot-c"
    port: %d
    exit_proxy: %q
    country: "US"
`, subSrv1.URL+"/sub1", healthSrv.URL+"/health", geo1.URL()+"/g1", geo2.URL()+"/g2",
		slotPorts[0], fmt.Sprintf("socks5://rm-eau:rm-eap@%s", egA.Addr()),
		slotPorts[1], fmt.Sprintf("socks5://rm-ecu:rm-ecp@%s", egC.Addr()))

	workDir := t.TempDir()
	cfgPath := filepath.Join(workDir, "config.yaml")
	stateDir := filepath.Join(workDir, "state")
	if err := os.WriteFile(cfgPath, []byte(cfgV1), 0o600); err != nil {
		t.Fatal(err)
	}

	logs, _, _ := startManagedProxyBridge(t, bin, mihomoBin, cfgPath, stateDir, slotPorts)
	waitSlotsUnlocked(t, stateDir, []string{"slot-a", "slot-c"}, logs)

	slotAAddr := fmt.Sprintf("127.0.0.1:%d", slotPorts[0])
	slotCAddr := fmt.Sprintf("127.0.0.1:%d", slotPorts[1])

	connA, err := testkit.DialThroughSOCKS5(slotAAddr, echoAddr.IP.String(), echoAddr.Port)
	if err != nil {
		t.Fatalf("dial slot-a: %v", err)
	}
	defer connA.Close()
	assertSOCKS5Echo(t, connA, "before-remove")

	connC, err := testkit.DialThroughSOCKS5(slotCAddr, echoAddr.IP.String(), echoAddr.Port)
	if err != nil {
		t.Fatalf("dial slot-c: %v", err)
	}
	defer connC.Close()
	assertSOCKS5Echo(t, connC, "slot-c-before-remove")

	// Update config: remove slot-c, switch subscription URL & bridges to bridge-2, shorten country_check.interval to 150ms.
	cfgV2 := fmt.Sprintf(`
subscription:
  url: %q
  refresh_interval: "15m"
bridges:
  - "bridge-2"
bridge_check:
  url: %q
  interval: "1s"
country_check:
  interval: "150ms"
  services:
    - %q
    - %q
slots:
  - name: "slot-a"
    port: %d
    exit_proxy: %q
    country: "US"
`, subSrv2.URL+"/sub2", healthSrv.URL+"/health", geo1.URL()+"/g1", geo2.URL()+"/g2",
		slotPorts[0], fmt.Sprintf("socks5://rm-eau:rm-eap@%s", egA.Addr()))

	b2Before := bridge2.ConnectCount.Load()
	writeConfigAtomic(t, cfgPath, cfgV2)

	// Wait for slot-c's port to close (removed) and status to show only slot-a + bridge-2.
	waitCondition(t, 10*time.Second, func() bool {
		c, derr := net.DialTimeout("tcp", slotCAddr, 100*time.Millisecond)
		if derr == nil {
			_ = c.Close()
			return false
		}
		st, _ := runStatusJSON(t, bin, stateDir)
		return len(st.Slots) == 1 && st.SelectedBridge == "bridge-2"
	}, fmt.Sprintf("expected slot-c removed and bridge-2 selected; logs:\n%s", logs.String()))

	// slot-c's existing connection must be closed.
	_ = connC.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, rerr := connC.Read(make([]byte, 16)); rerr == nil {
		t.Fatalf("expected removed slot-c TCP connection to close")
	}

	// slot-a's pre-existing stream stays alive AND new requests route via bridge-2!
	assertSOCKS5Echo(t, connA, "after-remove-and-sub-switch")
	if body, code, err := httpGetViaSlot(slotAAddr, targetSrv.URL); err != nil || code != http.StatusOK || body != "LIVE_SUB_OK" {
		t.Fatalf("slot-a HTTP failed after bridge-2 switch: code=%d body=%q err=%v", code, body, err)
	}
	if bridge2.ConnectCount.Load() <= b2Before {
		t.Fatalf("expected traffic through bridge-2, count=%d->%d", b2Before, bridge2.ConnectCount.Load())
	}

	// Verify country_check.interval updated from 10m to 150ms live: flip geo to CA and observe fast block.
	geo1.SetDefault(testkit.GeoRule{IP: "203.0.113.99", Country: "CA"})
	geo2.SetDefault(testkit.GeoRule{IP: "203.0.113.99", Country: "CA"})
	waitCondition(t, 5*time.Second, func() bool {
		st, _ := runStatusJSON(t, bin, stateDir)
		return len(st.Slots) == 1 && st.Slots[0].State == "blocked" && !st.Slots[0].GateOpen
	}, fmt.Sprintf("expected slot-a to detect geo change promptly under updated 150ms interval; logs:\n%s", logs.String()))

	// Restore geo to US and wait for unlock.
	geo1.SetDefault(testkit.GeoRule{IP: "203.0.113.10", Country: "US"})
	geo2.SetDefault(testkit.GeoRule{IP: "203.0.113.10", Country: "US"})
	waitCondition(t, 5*time.Second, func() bool {
		st, _ := runStatusJSON(t, bin, stateDir)
		return len(st.Slots) == 1 && st.Slots[0].GateOpen
	}, fmt.Sprintf("expected slot-a to recover after geo restored; logs:\n%s", logs.String()))

	// Changing subscription.url to a failing URL during hot reload must log warning & keep slot-a running.
	failSub2.Store(true)
	subSecretFailURL := subSrv2.URL + "/broken-sub-secret-path?token=broken-sub-tok-555"
	cfgV3 := strings.Replace(cfgV2, subSrv2.URL+"/sub2", subSecretFailURL, 1)
	writeConfigAtomic(t, cfgPath, cfgV3)

	waitCondition(t, 10*time.Second, func() bool {
		st, _ := runStatusJSON(t, bin, stateDir)
		return len(st.Warnings) > 0
	}, fmt.Sprintf("expected warning in status when updated subscription URL fails; logs:\n%s", logs.String()))

	if body, code, err := httpGetViaSlot(slotAAddr, targetSrv.URL); err != nil || code != http.StatusOK || body != "LIVE_SUB_OK" {
		t.Fatalf("expected slot-a to keep working after failed sub URL reload: code=%d body=%q err=%v", code, body, err)
	}

	logBytes, _ := os.ReadFile(filepath.Join(stateDir, "proxy-bridge.log"))
	_, rawStatus := runStatusJSON(t, bin, stateDir)
	assertNoSecrets(t, []string{"broken-sub-secret-path", "broken-sub-tok-555"}, map[string]string{
		"proxy-bridge.log": string(logBytes),
		"status --json":    rawStatus,
		"stdout/stderr":    logs.String(),
	})
}

func TestHotReloadInvalidConfigSyncthingConflictAndSecretRedaction(t *testing.T) {
	bin := buildProxyBridgeBinary(t, "")
	mihomoBin := findMihomoBinary(t)
	echoAddr := startEchoServer(t)

	targetSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("CONFLICT_INV_OK"))
	}))
	defer targetSrv.Close()

	healthSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer healthSrv.Close()

	bridge1, err := testkit.StartSOCKS5Proxy("inv-b1u", "inv-b1p")
	if err != nil {
		t.Fatal(err)
	}
	defer bridge1.Close()

	eg1, err := testkit.StartSOCKS5Proxy("inv-e1u", "inv-e1p")
	if err != nil {
		t.Fatal(err)
	}
	defer eg1.Close()

	geo1 := testkit.StartGeoServer(testkit.GeoRule{IP: "203.0.113.10", Country: "US"})
	defer geo1.Close()
	geo2 := testkit.StartGeoServer(testkit.GeoRule{IP: "203.0.113.10", Country: "US"})
	defer geo2.Close()

	b1H, b1P := bridge1.HostPort()
	subYAML := fmt.Sprintf(`proxies:
  - name: "bridge-1"
    type: socks5
    server: %s
    port: %d
    username: inv-b1u
    password: inv-b1p
`, b1H, b1P)
	subSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(subYAML))
	}))
	defer subSrv.Close()

	slotPorts := reserveFreeLoopbackPorts(t, 1)
	cfgValid := fmt.Sprintf(`
subscription:
  url: %q
bridges:
  - "bridge-1"
bridge_check:
  url: %q
  interval: "1s"
country_check:
  interval: "5m"
  services:
    - %q
    - %q
slots:
  - name: "slot-1"
    port: %d
    exit_proxy: %q
    country: "US"
`, subSrv.URL+"/sub-valid", healthSrv.URL+"/health", geo1.URL()+"/g1", geo2.URL()+"/g2",
		slotPorts[0], fmt.Sprintf("socks5://inv-e1u:inv-e1p@%s", eg1.Addr()))

	workDir := t.TempDir()
	cfgPath := filepath.Join(workDir, "config.yaml")
	stateDir := filepath.Join(workDir, "state")
	if err := os.WriteFile(cfgPath, []byte(cfgValid), 0o600); err != nil {
		t.Fatal(err)
	}

	logs, _, _ := startManagedProxyBridge(t, bin, mihomoBin, cfgPath, stateDir, slotPorts)
	waitSlotsUnlocked(t, stateDir, []string{"slot-1"}, logs)

	slotAddr := fmt.Sprintf("127.0.0.1:%d", slotPorts[0])
	conn, err := testkit.DialThroughSOCKS5(slotAddr, echoAddr.IP.String(), echoAddr.Port)
	if err != nil {
		t.Fatalf("dial slot-1 echo: %v", err)
	}
	defer conn.Close()
	assertSOCKS5Echo(t, conn, "initial-ok")

	// 1. Create and modify Syncthing conflict copies + temp files: MUST be completely ignored.
	eventsBeforeConflict := len(readLogEvents(t, stateDir))
	conflictPath := filepath.Join(workDir, "config.sync-conflict-20261217-120000-ABCDEFG.yaml")
	if err := os.WriteFile(conflictPath, []byte("invalid: [unclosed"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(conflictPath, []byte(strings.Replace(cfgValid, "US", "DE", 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	tmpSyncthing := filepath.Join(workDir, ".syncthing.config.yaml.tmp")
	if err := os.WriteFile(tmpSyncthing, []byte("subscription:\n  url: invalid"), 0o600); err != nil {
		t.Fatal(err)
	}

	time.Sleep(350 * time.Millisecond)
	if got := len(readLogEvents(t, stateDir)); got != eventsBeforeConflict {
		t.Fatalf("expected Syncthing conflict/temp files to trigger 0 log events, got %d -> %d", eventsBeforeConflict, got)
	}
	stAfterConflict, _ := runStatusJSON(t, bin, stateDir)
	if len(stAfterConflict.Warnings) != 0 || !stAfterConflict.Slots[0].GateOpen {
		t.Fatalf("expected no warnings and slot-1 still open after conflict files, got %+v", stAfterConflict)
	}
	assertSOCKS5Echo(t, conn, "after-conflict-ignored")

	// 2. Write an invalid config containing synthetic secrets -> previous config & stream stay intact,
	// sanitized error is logged, warning appears in status, and NO secrets leak!
	badSecrets := []string{
		"hotreload-bad-user",
		"hotreload-bad-pass-999",
		"hotreload-sub-secret",
		"hotreload-tok-xyz",
	}
	cfgInvalid := fmt.Sprintf(`
subscription:
  url: "https://127.0.0.1:19999/hotreload-sub-secret?token=hotreload-tok-xyz"
bridges:
  - "bridge-1"
slots:
  - name: "slot-1"
    port: %d
    exit_proxy: "hotreload-bad-user:hotreload-bad-pass-999@127.0.0.1:31001"
    country: "US"
`, slotPorts[0])
	writeConfigAtomic(t, cfgPath, cfgInvalid)

	waitCondition(t, 10*time.Second, func() bool {
		for _, ev := range readLogEvents(t, stateDir) {
			if ev.Event == "config_reload_error" {
				return true
			}
		}
		return false
	}, fmt.Sprintf("expected config_reload_error event in proxy-bridge.log; logs:\n%s", logs.String()))

	// Existing stream and new HTTP requests keep working.
	assertSOCKS5Echo(t, conn, "during-invalid-config")
	if body, code, err := httpGetViaSlot(slotAddr, targetSrv.URL); err != nil || code != http.StatusOK || body != "CONFLICT_INV_OK" {
		t.Fatalf("expected slot-1 HTTP to keep working during invalid config, code=%d body=%q err=%v", code, body, err)
	}

	stInvalid, rawInvalidJSON := runStatusJSON(t, bin, stateDir)
	if len(stInvalid.Warnings) == 0 {
		t.Fatalf("expected config reload warning in status, got %+v", stInvalid)
	}
	humanInvalid := runStatusHuman(t, bin, stateDir)
	if !strings.Contains(humanInvalid, "Предупреждения:") {
		t.Fatalf("expected human status warnings section, got:\n%s", humanInvalid)
	}

	logBytes, err := os.ReadFile(filepath.Join(stateDir, "proxy-bridge.log"))
	if err != nil {
		t.Fatal(err)
	}
	assertNoSecrets(t, badSecrets, map[string]string{
		"proxy-bridge.log": string(logBytes),
		"status --json":    rawInvalidJSON,
		"status human":     humanInvalid,
		"stdout/stderr":    logs.String(),
	})

	// 3. Restore valid config -> warning clears and stream keeps working.
	writeConfigAtomic(t, cfgPath, cfgValid)
	waitCondition(t, 10*time.Second, func() bool {
		st, _ := runStatusJSON(t, bin, stateDir)
		return len(st.Warnings) == 0 && len(st.Slots) == 1 && st.Slots[0].GateOpen
	}, fmt.Sprintf("expected status warnings to clear after restoring valid config; logs:\n%s", logs.String()))
	assertSOCKS5Echo(t, conn, "after-restore-valid")
}
