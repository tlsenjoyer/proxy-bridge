package e2e_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tlsenjoyer/proxy-bridge/internal/testkit"
)

func TestSubscriptionCacheCreatedAndFallbackOnStartup(t *testing.T) {
	bin := buildProxyBridgeBinary(t, "")
	mihomoBin := findMihomoBinary(t)

	targetSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("CACHE_OK"))
	}))
	defer targetSrv.Close()

	healthSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer healthSrv.Close()

	bridge1, err := testkit.StartSOCKS5Proxy("sub-b1u", "sub-b1p")
	if err != nil {
		t.Fatal(err)
	}
	defer bridge1.Close()

	tracker := testkit.NewExitTracker()
	eg1, err := testkit.StartSOCKS5Proxy("sub-e1u", "sub-e1p")
	if err != nil {
		t.Fatal(err)
	}
	eg1.Label = "eg1"
	eg1.Tracker = tracker
	defer eg1.Close()

	geo1 := testkit.StartGeoServerWithTracker(testkit.GeoRule{IP: "203.0.113.10", Country: "US"}, tracker)
	defer geo1.Close()
	geo2 := testkit.StartGeoServerWithTracker(testkit.GeoRule{IP: "203.0.113.10", Country: "US"}, tracker)
	defer geo2.Close()

	b1H, b1P := bridge1.HostPort()
	subYAML := fmt.Sprintf(`proxies:
  - name: "bridge-1"
    type: socks5
    server: %s
    port: %d
    username: sub-b1u
    password: sub-b1p
`, b1H, b1P)

	var subMode atomic.Int32 // 0=valid, 1=http500, 2=base64
	subSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch subMode.Load() {
		case 1:
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte("upstream error"))
		case 2:
			_, _ = w.Write([]byte(base64.StdEncoding.EncodeToString([]byte("ss://YWVzOjEyMw@1.2.3.4:8388#n"))))
		default:
			_, _ = w.Write([]byte(subYAML))
		}
	}))
	defer subSrv.Close()

	slotPorts := testkit.ReserveLoopbackPorts(t, 1)
	subSecretURL := subSrv.URL + "/cache-sub-secret-path?token=cache-sub-secret-token"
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
`, subSecretURL, healthSrv.URL+"/health", geo1.URL()+"/g1", geo2.URL()+"/g2",
		slotPorts[0], fmt.Sprintf("socks5://sub-e1u:sub-e1p@%s", eg1.Addr()))

	workDir := t.TempDir()
	cfgPath := filepath.Join(workDir, "config.yaml")
	if err := os.WriteFile(cfgPath, []byte(cfgYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	stateDir := filepath.Join(workDir, "state")

	runOnce := func() (stop func(), logs *syncBuffer) {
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

		stopFn := func() {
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
		waitReadyLog(t, waitDone, outBuf)
		waitPortReady(t, fmt.Sprintf("127.0.0.1:%d", slotPorts[0]), waitDone, outBuf)
		return stopFn, outBuf
	}

	// 1. First run fetches remote subscription and persists <state_dir>/subscription.yaml with 0600.
	stop1, logs1 := runOnce()
	waitSlotsUnlocked(t, stateDir, []string{"slot-1"}, logs1)

	cachePath := filepath.Join(stateDir, "subscription.yaml")
	cacheBytes, err := os.ReadFile(cachePath)
	if err != nil {
		stop1()
		t.Fatalf("expected cached subscription.yaml to exist: %v", err)
	}
	if string(cacheBytes) != subYAML {
		stop1()
		t.Fatalf("cached subscription.yaml mismatch:\ngot:\n%s\nwant:\n%s", string(cacheBytes), subYAML)
	}
	if runtime.GOOS != "windows" {
		info, err := os.Stat(cachePath)
		if err != nil {
			stop1()
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0o600 {
			stop1()
			t.Fatalf("subscription.yaml perm = %04o, want 0600", info.Mode().Perm())
		}
	}
	stop1()

	// 2. Next run with remote returning HTTP 500 must fall back to local subscription.yaml.
	subMode.Store(1)
	stop2, logs2 := runOnce()
	defer stop2()

	var st statusJSON
	var rawJSON string
	waitCondition(t, 10*time.Second, func() bool {
		out, err := exec.Command(bin, "status", "--state-dir", stateDir, "--json").CombinedOutput()
		if err != nil {
			return false
		}
		rawJSON = string(out)
		if err := json.Unmarshal(out, &st); err != nil {
			return false
		}
		return len(st.Slots) == 1 && st.Slots[0].GateOpen
	}, fmt.Sprintf("expected slot-1 to unlock on second startup using cached subscription; logs:\n%s", logs2.String()))

	if body, code, err := httpGetViaSlot(fmt.Sprintf("127.0.0.1:%d", slotPorts[0]), targetSrv.URL); err != nil || code != http.StatusOK || body != "CACHE_OK" {
		t.Fatalf("slot-1 failed using cached subscription on startup: code=%d body=%q err=%v", code, body, err)
	}

	if len(st.Warnings) == 0 {
		t.Fatalf("expected status warnings when starting from cached subscription fallback, got %+v", st)
	}
	humanOut := runStatusHuman(t, bin, stateDir)
	if !strings.Contains(humanOut, "Предупреждения:") {
		t.Fatalf("expected human status warnings section, got:\n%s", humanOut)
	}

	rawLogBytes, _ := os.ReadFile(filepath.Join(stateDir, "proxy-bridge.log"))
	for _, secret := range []string{"cache-sub-secret-path", "cache-sub-secret-token", "sub-b1u", "sub-b1p", "sub-e1u", "sub-e1p"} {
		for label, txt := range map[string]string{
			"status_json":  rawJSON,
			"status_human": humanOut,
			"daemon_logs":  logs2.String(),
			"event_log":    string(rawLogBytes),
		} {
			if strings.Contains(txt, secret) {
				t.Fatalf("secret %q leaked in %s:\n%s", secret, label, txt)
			}
		}
	}
}

func startEchoServer(t *testing.T) *net.TCPAddr {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()
	return ln.Addr().(*net.TCPAddr)
}

func assertSOCKS5Echo(t *testing.T, c net.Conn, msg string) {
	t.Helper()
	_ = c.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := io.WriteString(c, msg); err != nil {
		t.Fatalf("write echo %q: %v", msg, err)
	}
	buf := make([]byte, len(msg))
	if _, err := io.ReadFull(c, buf); err != nil {
		t.Fatalf("read echo %q: %v", msg, err)
	}
	if string(buf) != msg {
		t.Fatalf("echo = %q, want %q", string(buf), msg)
	}
}

func assertNoSecrets(t *testing.T, secrets []string, sources map[string]string) {
	t.Helper()
	for _, sec := range secrets {
		for label, text := range sources {
			if strings.Contains(text, sec) {
				t.Fatalf("secret %q leaked in %s:\n%s", sec, label, text)
			}
		}
	}
}

func TestManualUpdateSubscriptionLiveReloadAndFailurePreservesCacheAndStreams(t *testing.T) {
	bin := buildProxyBridgeBinary(t, "")
	echoAddr := startEchoServer(t)

	targetSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("MANUAL_SUB_OK"))
	}))
	defer targetSrv.Close()

	healthSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer healthSrv.Close()

	bridge1, err := testkit.StartSOCKS5Proxy("man-b1u", "man-b1p")
	if err != nil {
		t.Fatal(err)
	}
	defer bridge1.Close()

	bridge2, err := testkit.StartSOCKS5Proxy("man-b2u", "man-b2p")
	if err != nil {
		t.Fatal(err)
	}
	defer bridge2.Close()

	tracker := testkit.NewExitTracker()
	eg1, err := testkit.StartSOCKS5Proxy("man-e1u", "man-e1p")
	if err != nil {
		t.Fatal(err)
	}
	eg1.Label = "eg1"
	eg1.Tracker = tracker
	defer eg1.Close()

	geo1 := testkit.StartGeoServerWithTracker(testkit.GeoRule{IP: "203.0.113.10", Country: "US"}, tracker)
	defer geo1.Close()
	geo2 := testkit.StartGeoServerWithTracker(testkit.GeoRule{IP: "203.0.113.10", Country: "US"}, tracker)
	defer geo2.Close()

	b1H, b1P := bridge1.HostPort()
	b2H, b2P := bridge2.HostPort()
	subV1 := fmt.Sprintf(`proxies:
  - name: "bridge-1"
    type: socks5
    server: %s
    port: %d
    username: man-b1u
    password: man-b1p
`, b1H, b1P)
	subV2 := fmt.Sprintf(`proxies:
  - name: "bridge-1"
    type: socks5
    server: %s
    port: %d
    username: man-b2u
    password: man-b2p
`, b2H, b2P)

	var subMu sync.Mutex
	subStatus := http.StatusOK
	subBody := subV1
	subSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		subMu.Lock()
		st := subStatus
		bd := subBody
		subMu.Unlock()
		w.WriteHeader(st)
		_, _ = w.Write([]byte(bd))
	}))
	subSrvClosed := false
	defer func() {
		if !subSrvClosed {
			subSrv.Close()
		}
	}()

	slotPorts := testkit.ReserveLoopbackPorts(t, 1)
	subSecretURL := subSrv.URL + "/manual-sub-secret-path?token=manual-sub-query-secret"
	cfgYAML := fmt.Sprintf(`
subscription:
  url: %q
  refresh_interval: "1h"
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
`, subSecretURL, healthSrv.URL+"/health", geo1.URL()+"/g1", geo2.URL()+"/g2",
		slotPorts[0], fmt.Sprintf("socks5://man-e1u:man-e1p@%s", eg1.Addr()))

	stateDir, logs := startProxyBridgeWithState(t, cfgYAML, slotPorts)
	waitSlotsUnlocked(t, stateDir, []string{"slot-1"}, logs)

	// Open long-lived TCP stream on slot-1 before any subscription updates.
	slotAddr := fmt.Sprintf("127.0.0.1:%d", slotPorts[0])
	streamConn, err := testkit.DialThroughSOCKS5(slotAddr, echoAddr.IP.String(), echoAddr.Port)
	if err != nil {
		t.Fatalf("dial slot-1 echo: %v", err)
	}
	defer streamConn.Close()
	assertSOCKS5Echo(t, streamConn, "stream-initial")

	// 1. Valid manual update switches bridge-1 target from bridge1 to bridge2 without dropping streamConn.
	subMu.Lock()
	subStatus = http.StatusOK
	subBody = subV2
	subMu.Unlock()

	out, err := exec.Command(bin, "update-subscription", "--state-dir", stateDir).CombinedOutput()
	if err != nil {
		t.Fatalf("update-subscription failed: %v\noutput:\n%s", err, string(out))
	}
	if !strings.Contains(string(out), "subscription updated: 1 active bridge(s)") {
		t.Fatalf("unexpected update-subscription output: %q", string(out))
	}

	assertSOCKS5Echo(t, streamConn, "stream-after-v2")

	cachePath := filepath.Join(stateDir, "subscription.yaml")
	gotCache, err := os.ReadFile(cachePath)
	if err != nil {
		t.Fatalf("read subscription.yaml: %v", err)
	}
	if string(gotCache) != subV2 {
		t.Fatalf("subscription.yaml not updated to v2:\ngot:\n%s\nwant:\n%s", string(gotCache), subV2)
	}

	// New connections must route through bridge2 (even if bridge1 is closed or by counter).
	b2Before := bridge2.ConnectCount.Load()
	if body, code, err := httpGetViaSlot(slotAddr, targetSrv.URL); err != nil || code != http.StatusOK || body != "MANUAL_SUB_OK" {
		t.Fatalf("slot-1 HTTP request failed after manual update: code=%d body=%q err=%v", code, body, err)
	}
	if bridge2.ConnectCount.Load() <= b2Before {
		t.Fatalf("expected new connection via updated bridge2, conn count stayed %d", b2Before)
	}

	// 2. Failing updates (HTTP 500, Base64, missing proxies, network unreachable) must:
	//    - return non-zero from update-subscription without leaking subscription URL
	//    - keep subscription.yaml (subV2) intact with 0600 perms
	//    - log sanitized error in proxy-bridge.log and surface warning in status
	//    - never interrupt streamConn or new slot traffic!
	failCases := []struct {
		name      string
		setup     func()
		streamMsg string
	}{
		{
			name: "http_500",
			setup: func() {
				subMu.Lock()
				subStatus = http.StatusInternalServerError
				subBody = "internal error"
				subMu.Unlock()
			},
			streamMsg: "stream-during-500",
		},
		{
			name: "base64_format",
			setup: func() {
				subMu.Lock()
				subStatus = http.StatusOK
				subBody = base64.StdEncoding.EncodeToString([]byte("vmess://eyJhZGQiOiIxLjIuMy40In0="))
				subMu.Unlock()
			},
			streamMsg: "stream-during-base64",
		},
		{
			name: "missing_proxies_key",
			setup: func() {
				subMu.Lock()
				subStatus = http.StatusOK
				subBody = "port: 7890\nrules:\n  - MATCH,DIRECT\n"
				subMu.Unlock()
			},
			streamMsg: "stream-during-no-proxies",
		},
		{
			name: "network_error",
			setup: func() {
				subSrvClosed = true
				subSrv.Close()
			},
			streamMsg: "stream-during-net-err",
		},
	}

	secrets := []string{
		"manual-sub-secret-path", "manual-sub-query-secret",
		"man-b1u", "man-b1p", "man-b2u", "man-b2p", "man-e1u", "man-e1p",
	}

	for _, tc := range failCases {
		tc.setup()
		failOut, failErr := exec.Command(bin, "update-subscription", "--state-dir", stateDir).CombinedOutput()
		if failErr == nil {
			t.Fatalf("%s: expected update-subscription to fail, got output:\n%s", tc.name, string(failOut))
		}
		assertNoSecrets(t, secrets, map[string]string{tc.name + "_cli": string(failOut)})

		// Active stream and new traffic remain uninterrupted.
		assertSOCKS5Echo(t, streamConn, tc.streamMsg)
		if body, code, err := httpGetViaSlot(slotAddr, targetSrv.URL); err != nil || code != http.StatusOK || body != "MANUAL_SUB_OK" {
			t.Fatalf("%s: slot-1 traffic failed while keeping cached copy: code=%d body=%q err=%v", tc.name, code, body, err)
		}

		// Local cache remains v2 with owner-only permissions.
		curCache, err := os.ReadFile(cachePath)
		if err != nil || string(curCache) != subV2 {
			t.Fatalf("%s: subscription.yaml was modified or unreadable: err=%v got=%q", tc.name, err, string(curCache))
		}
		if runtime.GOOS != "windows" {
			info, err := os.Stat(cachePath)
			if err != nil || info.Mode().Perm() != 0o600 {
				t.Fatalf("%s: subscription.yaml perm=%v err=%v, want 0600", tc.name, info, err)
			}
		}
	}

	st, rawJSON := runStatusJSON(t, bin, stateDir)
	if len(st.Warnings) == 0 {
		t.Fatalf("expected status warnings after failed subscription refresh, got %+v", st)
	}
	humanOut := runStatusHuman(t, bin, stateDir)
	if !strings.Contains(humanOut, "Предупреждения:") {
		t.Fatalf("expected human status warnings, got:\n%s", humanOut)
	}

	events := readLogEvents(t, stateDir)
	foundErrEvent := false
	for _, ev := range events {
		if ev.Event == "subscription_refresh_error" {
			foundErrEvent = true
			break
		}
	}
	if !foundErrEvent {
		t.Fatalf("expected subscription_refresh_error in proxy-bridge.log, got %+v", events)
	}

	rawLogBytes, _ := os.ReadFile(filepath.Join(stateDir, "proxy-bridge.log"))
	assertNoSecrets(t, secrets, map[string]string{
		"status_json":  rawJSON,
		"status_human": humanOut,
		"daemon_logs":  logs.String(),
		"event_log":    string(rawLogBytes),
	})
}

func TestPeriodicSubscriptionRefreshDoesNotInterruptSlots(t *testing.T) {
	echoAddr := startEchoServer(t)

	targetSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("TIMER_SUB_OK"))
	}))
	defer targetSrv.Close()

	healthSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer healthSrv.Close()

	bridge1, err := testkit.StartSOCKS5Proxy("tmr-b1u", "tmr-b1p")
	if err != nil {
		t.Fatal(err)
	}
	defer bridge1.Close()

	bridge2, err := testkit.StartSOCKS5Proxy("tmr-b2u", "tmr-b2p")
	if err != nil {
		t.Fatal(err)
	}
	defer bridge2.Close()

	tracker := testkit.NewExitTracker()
	eg1, err := testkit.StartSOCKS5Proxy("tmr-e1u", "tmr-e1p")
	if err != nil {
		t.Fatal(err)
	}
	eg1.Label = "eg1"
	eg1.Tracker = tracker
	defer eg1.Close()

	geo1 := testkit.StartGeoServerWithTracker(testkit.GeoRule{IP: "203.0.113.10", Country: "US"}, tracker)
	defer geo1.Close()
	geo2 := testkit.StartGeoServerWithTracker(testkit.GeoRule{IP: "203.0.113.10", Country: "US"}, tracker)
	defer geo2.Close()

	b1H, b1P := bridge1.HostPort()
	b2H, b2P := bridge2.HostPort()
	subV1 := fmt.Sprintf(`proxies:
  - name: "bridge-1"
    type: socks5
    server: %s
    port: %d
    username: tmr-b1u
    password: tmr-b1p
`, b1H, b1P)
	subV2 := fmt.Sprintf(`proxies:
  - name: "bridge-1"
    type: socks5
    server: %s
    port: %d
    username: tmr-b2u
    password: tmr-b2p
`, b2H, b2P)

	var subMu sync.Mutex
	subBody := subV1
	var reqCount atomic.Int32
	subSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reqCount.Add(1)
		subMu.Lock()
		bd := subBody
		subMu.Unlock()
		_, _ = w.Write([]byte(bd))
	}))
	defer subSrv.Close()

	slotPorts := testkit.ReserveLoopbackPorts(t, 1)
	subSecretURL := subSrv.URL + "/timer-sub-secret?token=timer-tok"
	cfgYAML := fmt.Sprintf(`
subscription:
  url: %q
  refresh_interval: "350ms"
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
`, subSecretURL, healthSrv.URL+"/health", geo1.URL()+"/g1", geo2.URL()+"/g2",
		slotPorts[0], fmt.Sprintf("socks5://tmr-e1u:tmr-e1p@%s", eg1.Addr()))

	stateDir, logs := startProxyBridgeWithState(t, cfgYAML, slotPorts)
	waitSlotsUnlocked(t, stateDir, []string{"slot-1"}, logs)

	slotAddr := fmt.Sprintf("127.0.0.1:%d", slotPorts[0])
	streamConn, err := testkit.DialThroughSOCKS5(slotAddr, echoAddr.IP.String(), echoAddr.Port)
	if err != nil {
		t.Fatalf("dial slot-1 echo: %v", err)
	}
	defer streamConn.Close()
	assertSOCKS5Echo(t, streamConn, "timer-init")

	// Serve invalid Base64 briefly so a periodic tick fails, then recover to subV2.
	subMu.Lock()
	subBody = "bm90LXlhbWw="
	subMu.Unlock()

	waitCondition(t, 5*time.Second, func() bool {
		for _, ev := range readLogEvents(t, stateDir) {
			if ev.Event == "subscription_refresh_error" {
				return true
			}
		}
		return false
	}, fmt.Sprintf("expected periodic subscription_refresh_error event; logs:\n%s", logs.String()))

	assertSOCKS5Echo(t, streamConn, "timer-during-err")

	// Recover with v2 and wait for periodic refresh to apply it.
	subMu.Lock()
	subBody = subV2
	subMu.Unlock()

	waitCondition(t, 5*time.Second, func() bool {
		data, err := os.ReadFile(filepath.Join(stateDir, "subscription.yaml"))
		return err == nil && string(data) == subV2
	}, fmt.Sprintf("expected periodic timer to update subscription.yaml to v2; logs:\n%s", logs.String()))

	assertSOCKS5Echo(t, streamConn, "timer-after-v2")

	b2Before := bridge2.ConnectCount.Load()
	if body, code, err := httpGetViaSlot(slotAddr, targetSrv.URL); err != nil || code != http.StatusOK || body != "TIMER_SUB_OK" {
		t.Fatalf("slot-1 HTTP request failed after periodic update: code=%d body=%q err=%v", code, body, err)
	}
	if bridge2.ConnectCount.Load() <= b2Before {
		t.Fatalf("expected new connection via periodically updated bridge2, conn count stayed %d", b2Before)
	}

	rawLogBytes, _ := os.ReadFile(filepath.Join(stateDir, "proxy-bridge.log"))
	assertNoSecrets(t, []string{"timer-sub-secret", "timer-tok", "tmr-b1u", "tmr-b1p", "tmr-b2u", "tmr-b2p", "tmr-e1u", "tmr-e1p"}, map[string]string{
		"daemon_logs": logs.String(),
		"event_log":   string(rawLogBytes),
	})
}

func TestVanishedBridgeWarningAndZeroBridgeReject(t *testing.T) {
	bin := buildProxyBridgeBinary(t, "")

	targetSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("VANISH_OK"))
	}))
	defer targetSrv.Close()

	healthSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer healthSrv.Close()

	bridge1, err := testkit.StartSOCKS5Proxy("van-b1u", "van-b1p")
	if err != nil {
		t.Fatal(err)
	}
	defer bridge1.Close()

	bridge2, err := testkit.StartSOCKS5Proxy("van-b2u", "van-b2p")
	if err != nil {
		t.Fatal(err)
	}
	defer bridge2.Close()

	tracker := testkit.NewExitTracker()
	eg1, err := testkit.StartSOCKS5Proxy("van-e1u", "van-e1p")
	if err != nil {
		t.Fatal(err)
	}
	eg1.Label = "eg1"
	eg1.Tracker = tracker
	defer eg1.Close()

	geo1 := testkit.StartGeoServerWithTracker(testkit.GeoRule{IP: "203.0.113.10", Country: "US"}, tracker)
	defer geo1.Close()
	geo2 := testkit.StartGeoServerWithTracker(testkit.GeoRule{IP: "203.0.113.10", Country: "US"}, tracker)
	defer geo2.Close()

	b1H, b1P := bridge1.HostPort()
	b2H, b2P := bridge2.HostPort()
	subBoth := fmt.Sprintf(`proxies:
  - name: "bridge-1"
    type: socks5
    server: %s
    port: %d
    username: van-b1u
    password: van-b1p
  - name: "bridge-2"
    type: socks5
    server: %s
    port: %d
    username: van-b2u
    password: van-b2p
`, b1H, b1P, b2H, b2P)

	subOnlyB2 := fmt.Sprintf(`proxies:
  - name: "bridge-2"
    type: socks5
    server: %s
    port: %d
    username: van-b2u
    password: van-b2p
`, b2H, b2P)

	subNoMatch := fmt.Sprintf(`proxies:
  - name: "unrelated-node"
    type: socks5
    server: %s
    port: %d
    username: van-b2u
    password: van-b2p
`, b2H, b2P)

	var subMu sync.Mutex
	subBody := subBoth
	subSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		subMu.Lock()
		bd := subBody
		subMu.Unlock()
		_, _ = w.Write([]byte(bd))
	}))
	defer subSrv.Close()

	slotPorts := testkit.ReserveLoopbackPorts(t, 1)
	cfgYAML := fmt.Sprintf(`
subscription:
  url: %q
  refresh_interval: "1h"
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
`, subSrv.URL+"/vanish-sub-secret", healthSrv.URL+"/health", geo1.URL()+"/g1", geo2.URL()+"/g2",
		slotPorts[0], fmt.Sprintf("socks5://van-e1u:van-e1p@%s", eg1.Addr()))

	stateDir, logs := startProxyBridgeWithState(t, cfgYAML, slotPorts)
	waitSlotsUnlocked(t, stateDir, []string{"slot-1"}, logs)

	// 1. Remove bridge-1 from subscription and trigger manual update.
	subMu.Lock()
	subBody = subOnlyB2
	subMu.Unlock()

	updOut, err := exec.Command(bin, "update-subscription", "--state-dir", stateDir).CombinedOutput()
	if err != nil {
		t.Fatalf("update-subscription (bridge-1 vanished) failed: %v\noutput:\n%s", err, string(updOut))
	}
	if !strings.Contains(string(updOut), "bridge-1") {
		t.Fatalf("expected update-subscription output to warn about vanished bridge-1, got:\n%s", string(updOut))
	}

	var st statusJSON
	var rawJSON string
	waitCondition(t, 5*time.Second, func() bool {
		st, rawJSON = runStatusJSON(t, bin, stateDir)
		return st.SelectedBridge == "bridge-2" && len(st.Bridges) == 2 && st.Bridges[0].Missing && !st.Bridges[1].Missing && st.Bridges[1].Alive
	}, fmt.Sprintf("expected status to show bridge-1 missing and bridge-2 selected; last:\n%s", rawJSON))

	if len(st.Warnings) == 0 || !strings.Contains(strings.Join(st.Warnings, "\n"), "bridge-1") {
		t.Fatalf("expected status warnings to mention vanished bridge-1, got %+v", st.Warnings)
	}
	humanOut := runStatusHuman(t, bin, stateDir)
	if !strings.Contains(humanOut, "Предупреждения:") || !strings.Contains(humanOut, "отсутствует в подписке") {
		t.Fatalf("expected human status missing-bridge warning, got:\n%s", humanOut)
	}

	// Verify proxy-bridge.log recorded bridge_missing for bridge-1.
	foundMissingLog := false
	for _, ev := range readLogEvents(t, stateDir) {
		if ev.Event == "bridge_missing" && strings.Contains(ev.Reason, "bridge-1") {
			foundMissingLog = true
			break
		}
	}
	if !foundMissingLog {
		t.Fatalf("expected bridge_missing log event for bridge-1")
	}

	// Remaining bridge-2 must continue routing slot-1 traffic.
	slotAddr := fmt.Sprintf("127.0.0.1:%d", slotPorts[0])
	if body, code, err := httpGetViaSlot(slotAddr, targetSrv.URL); err != nil || code != http.StatusOK || body != "VANISH_OK" {
		t.Fatalf("slot-1 failed using remaining bridge-2: code=%d body=%q err=%v", code, body, err)
	}

	// 2. Remove bridge-2 as well (0 matching bridges) -> must route bridges to REJECT, zero direct bypass!
	subMu.Lock()
	subBody = subNoMatch
	subMu.Unlock()

	if out2, err := exec.Command(bin, "update-subscription", "--state-dir", stateDir).CombinedOutput(); err != nil {
		t.Fatalf("update-subscription (0 bridges) failed: %v\noutput:\n%s", err, string(out2))
	}

	st0, raw0 := runStatusJSON(t, bin, stateDir)
	if st0.SelectedBridge != "none" || !st0.Bridges[0].Missing || !st0.Bridges[1].Missing || len(st0.Warnings) < 2 {
		t.Fatalf("expected both bridges missing and selected_bridge=='none', got:\n%s", raw0)
	}

	egCountBefore := eg1.ConnectCount.Load()
	if body, code, err := httpGetViaSlot(slotAddr, targetSrv.URL); err == nil && code == http.StatusOK {
		t.Fatalf("expected slot-1 to reject traffic with 0 matching bridges, got 200 %q", body)
	}
	if eg1.ConnectCount.Load() != egCountBefore {
		t.Fatalf("direct exit bypass detected with 0 matching bridges! before=%d after=%d", egCountBefore, eg1.ConnectCount.Load())
	}
}
