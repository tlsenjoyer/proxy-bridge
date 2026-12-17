package mihomo_test

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"testing"
	"time"

	"github.com/tlsenjoyer/proxy-bridge/internal/config"
	"github.com/tlsenjoyer/proxy-bridge/internal/mihomo"
	"github.com/tlsenjoyer/proxy-bridge/internal/testkit"
)

func TestStartInitialGateProbeAndTargetedDisconnect(t *testing.T) {
	mihomoBin := os.Getenv("PROXY_BRIDGE_MIHOMO_BIN")
	if mihomoBin == "" {
		t.Skip("PROXY_BRIDGE_MIHOMO_BIN not set")
	}

	targetSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("OK"))
	}))
	defer targetSrv.Close()

	// Long-lived TCP echo server to test targeted connection closing.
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
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()
	echoAddr := echoLn.Addr().(*net.TCPAddr)

	healthSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer healthSrv.Close()

	b1, err := testkit.StartSOCKS5Proxy("b1u", "b1p")
	if err != nil {
		t.Fatal(err)
	}
	defer b1.Close()

	eg1, err := testkit.StartSOCKS5Proxy("e1u", "e1p")
	if err != nil {
		t.Fatal(err)
	}
	defer eg1.Close()

	b1H, b1P := b1.HostPort()
	eg1H, eg1P := eg1.HostPort()

	slot1Port := freeLoopbackPort(t)
	slot2Port := freeLoopbackPort(t)

	cfg := &config.Config{
		BridgeCheck: config.BridgeCheckConfig{
			URL:      healthSrv.URL + "/health",
			Interval: 1 * time.Second,
		},
		Slots: []config.SlotConfig{
			{
				Name:    "slot-1",
				Port:    slot1Port,
				Country: "US",
				ParsedExitProxy: config.ExitProxy{
					Scheme:   "socks5",
					Host:     eg1H,
					Port:     eg1P,
					Username: "e1u",
					Password: "e1p",
				},
			},
			{
				Name:    "slot-10",
				Port:    slot2Port,
				Country: "US",
				ParsedExitProxy: config.ExitProxy{
					Scheme:   "socks5",
					Host:     eg1H,
					Port:     eg1P,
					Username: "e1u",
					Password: "e1p",
				},
			},
		},
	}
	bridges := []map[string]any{
		{"name": "b1", "type": "socks5", "server": b1H, "port": b1P, "username": "b1u", "password": "b1p"},
	}
	ctrlAddr, secret, err := mihomo.ReserveController()
	if err != nil {
		t.Fatal(err)
	}
	probeCfg, err := mihomo.ReserveProbe()
	if err != nil {
		t.Fatal(err)
	}
	yamlBytes, err := mihomo.BuildConfig(cfg, bridges, ctrlAddr, secret, probeCfg)
	if err != nil {
		t.Fatal(err)
	}

	slot1Addr := fmt.Sprintf("127.0.0.1:%d", slot1Port)
	slot2Addr := fmt.Sprintf("127.0.0.1:%d", slot2Port)
	probeAddr := fmt.Sprintf("127.0.0.1:%d", probeCfg.Port)

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	proc, err := mihomo.Start(ctx, mihomo.StartOptions{
		BinaryPath:     mihomoBin,
		WorkDir:        t.TempDir(),
		ConfigYAML:     yamlBytes,
		ControllerAddr: ctrlAddr,
		Secret:         secret,
		ListenAddrs:    []string{slot1Addr, slot2Addr, probeAddr},
		ReadyTimeout:   10 * time.Second,
	})
	if err != nil {
		t.Fatalf("Start failed: %v", err)
	}
	defer func() { _ = proc.Stop(2 * time.Second) }()

	// 1. Initially both slots must reject client traffic (gate starts at REJECT).
	slot1Client := httpClientViaProxy(slot1Addr, "", "")
	if resp, err := slot1Client.Get(targetSrv.URL); err == nil && resp.StatusCode == http.StatusOK {
		_ = resp.Body.Close()
		t.Fatalf("expected slot-1 to reject initial request while gate is REJECT")
	}

	// 2. Internal probe must bypass gate-slot-1 and succeed while slot-1 is blocked.
	probeClient := httpClientViaProxy(probeAddr, "probe-slot-1", probeCfg.Secret)
	resp, err := probeClient.Get(targetSrv.URL)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("internal-probe failed while slot blocked: err=%v resp=%v output:\n%s", err, resp, proc.Output())
	}
	_ = resp.Body.Close()

	// 3. Open both slot-1 and slot-10 via SetSlotGate.
	if err := proc.SetSlotGate(ctx, "slot-1", true); err != nil {
		t.Fatalf("SetSlotGate(slot-1, true): %v", err)
	}
	if err := proc.SetSlotGate(ctx, "slot-10", true); err != nil {
		t.Fatalf("SetSlotGate(slot-10, true): %v", err)
	}

	resp, err = slot1Client.Get(targetSrv.URL)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("slot-1 after unlock failed: err=%v resp=%v", err, resp)
	}
	_ = resp.Body.Close()

	// 4. Open long-lived TCP connections on both slot-1 and slot-10.
	c1, err := testkit.DialThroughSOCKS5(slot1Addr, echoAddr.IP.String(), echoAddr.Port)
	if err != nil {
		t.Fatalf("dial slot-1 echo: %v", err)
	}
	defer c1.Close()
	c10, err := testkit.DialThroughSOCKS5(slot2Addr, echoAddr.IP.String(), echoAddr.Port)
	if err != nil {
		t.Fatalf("dial slot-10 echo: %v", err)
	}
	defer c10.Close()

	assertEcho(t, c1, "s1-before")
	assertEcho(t, c10, "s10-before")

	// 5. Block slot-1 and close its connections: slot-1 must drop, slot-10 must survive, probe must still work.
	if err := proc.SetSlotGate(ctx, "slot-1", false); err != nil {
		t.Fatalf("SetSlotGate(slot-1, false): %v", err)
	}
	if err := proc.CloseSlotConnections(ctx, "slot-1"); err != nil {
		t.Fatalf("CloseSlotConnections(slot-1): %v", err)
	}

	// slot-1 connection should observe EOF/error promptly.
	_ = c1.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 16)
	if _, err := c1.Read(buf); err == nil {
		t.Fatalf("expected closed slot-1 connection to fail read")
	}

	// slot-10 (prefix collision test!) must stay open and echo cleanly.
	assertEcho(t, c10, "s10-after")

	// Probe still works while slot-1 is blocked.
	resp, err = probeClient.Get(targetSrv.URL)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("internal-probe failed after slot-1 block: err=%v resp=%v", err, resp)
	}
	_ = resp.Body.Close()
}

func TestReloadConfigPreservesActiveConnectionsAndRejectsInvalidYAML(t *testing.T) {
	mihomoBin := os.Getenv("PROXY_BRIDGE_MIHOMO_BIN")
	if mihomoBin == "" {
		t.Skip("PROXY_BRIDGE_MIHOMO_BIN not set")
	}

	targetSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("RELOAD_OK"))
	}))
	defer targetSrv.Close()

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
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()
	echoAddr := echoLn.Addr().(*net.TCPAddr)

	healthSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer healthSrv.Close()

	b1, err := testkit.StartSOCKS5Proxy("b1u", "b1p")
	if err != nil {
		t.Fatal(err)
	}
	defer b1.Close()

	b2, err := testkit.StartSOCKS5Proxy("b2u", "b2p")
	if err != nil {
		t.Fatal(err)
	}
	defer b2.Close()

	eg1, err := testkit.StartSOCKS5Proxy("e1u", "e1p")
	if err != nil {
		t.Fatal(err)
	}
	defer eg1.Close()

	b1H, b1P := b1.HostPort()
	b2H, b2P := b2.HostPort()
	eg1H, eg1P := eg1.HostPort()

	slot1Port := freeLoopbackPort(t)
	slot2Port := freeLoopbackPort(t)

	cfg := &config.Config{
		BridgeCheck: config.BridgeCheckConfig{
			URL:      healthSrv.URL + "/health",
			Interval: 1 * time.Second,
		},
		Slots: []config.SlotConfig{
			{
				Name:    "slot-1",
				Port:    slot1Port,
				Country: "US",
				ParsedExitProxy: config.ExitProxy{
					Scheme:   "socks5",
					Host:     eg1H,
					Port:     eg1P,
					Username: "e1u",
					Password: "e1p",
				},
			},
			{
				Name:    "slot-2",
				Port:    slot2Port,
				Country: "US",
				ParsedExitProxy: config.ExitProxy{
					Scheme:   "socks5",
					Host:     eg1H,
					Port:     eg1P,
					Username: "e1u",
					Password: "e1p",
				},
			},
		},
	}

	bridges1 := []map[string]any{
		{"name": "b1", "type": "socks5", "server": b1H, "port": b1P, "username": "b1u", "password": "b1p"},
	}
	ctrlAddr, secret, err := mihomo.ReserveController()
	if err != nil {
		t.Fatal(err)
	}
	probeCfg, err := mihomo.ReserveProbe()
	if err != nil {
		t.Fatal(err)
	}
	yaml1, err := mihomo.BuildConfig(cfg, bridges1, ctrlAddr, secret, probeCfg)
	if err != nil {
		t.Fatal(err)
	}

	slot1Addr := fmt.Sprintf("127.0.0.1:%d", slot1Port)
	slot2Addr := fmt.Sprintf("127.0.0.1:%d", slot2Port)
	probeAddr := fmt.Sprintf("127.0.0.1:%d", probeCfg.Port)

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	proc, err := mihomo.Start(ctx, mihomo.StartOptions{
		BinaryPath:     mihomoBin,
		WorkDir:        t.TempDir(),
		ConfigYAML:     yaml1,
		ControllerAddr: ctrlAddr,
		Secret:         secret,
		ListenAddrs:    []string{slot1Addr, slot2Addr, probeAddr},
		ReadyTimeout:   10 * time.Second,
	})
	if err != nil {
		t.Fatalf("Start failed: %v", err)
	}
	defer func() { _ = proc.Stop(2 * time.Second) }()

	// Unlock slot-1, leave slot-2 blocked.
	if err := proc.SetSlotGate(ctx, "slot-1", true); err != nil {
		t.Fatalf("SetSlotGate(slot-1, true): %v", err)
	}

	// Open long-lived TCP echo connection on slot-1.
	c1, err := testkit.DialThroughSOCKS5(slot1Addr, echoAddr.IP.String(), echoAddr.Port)
	if err != nil {
		t.Fatalf("dial slot-1 echo: %v", err)
	}
	defer c1.Close()
	assertEcho(t, c1, "before-reload")

	// Reload config replacing b1 with b2.
	bridges2 := []map[string]any{
		{"name": "b2", "type": "socks5", "server": b2H, "port": b2P, "username": "b2u", "password": "b2p"},
	}
	yaml2, err := mihomo.BuildConfig(cfg, bridges2, ctrlAddr, secret, probeCfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := proc.ReloadConfig(ctx, yaml2); err != nil {
		t.Fatalf("ReloadConfig(yaml2) failed: %v", err)
	}

	// Existing TCP stream on slot-1 must stay open and echo.
	assertEcho(t, c1, "after-reload")

	// Gate states must be preserved: slot-1 unlocked, slot-2 still rejected.
	slot1Client := httpClientViaProxy(slot1Addr, "", "")
	resp, err := slot1Client.Get(targetSrv.URL)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("slot-1 new HTTP request failed after reload: err=%v resp=%v", err, resp)
	}
	_ = resp.Body.Close()

	slot2Client := httpClientViaProxy(slot2Addr, "", "")
	if resp2, err := slot2Client.Get(targetSrv.URL); err == nil && resp2.StatusCode == http.StatusOK {
		_ = resp2.Body.Close()
		t.Fatalf("expected slot-2 to remain blocked after reload")
	}

	// Verify bridges now contains b2 and not b1.
	_, proxies, err := proc.ProxyStatuses(ctx)
	if err != nil {
		t.Fatalf("ProxyStatuses: %v", err)
	}
	if _, ok := proxies["b2"]; !ok {
		t.Fatalf("expected b2 in proxies after reload")
	}
	if _, ok := proxies["b1"]; ok {
		t.Fatalf("expected b1 removed from proxies after reload")
	}

	// Invalid YAML must be rejected without breaking running b2 config.
	if err := proc.ReloadConfig(ctx, []byte("proxies: [invalid")); err == nil {
		t.Fatalf("expected ReloadConfig to fail on invalid YAML")
	}
	assertEcho(t, c1, "after-invalid-reload")
	resp, err = slot1Client.Get(targetSrv.URL)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("slot-1 failed after rejected reload: err=%v resp=%v", err, resp)
	}
	_ = resp.Body.Close()
}

func freeLoopbackPort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	p := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return p
}

func httpClientViaProxy(proxyAddr, user, pass string) *http.Client {
	u := &url.URL{Scheme: "http", Host: proxyAddr}
	if user != "" {
		u.User = url.UserPassword(user, pass)
	}
	return &http.Client{
		Transport: &http.Transport{Proxy: http.ProxyURL(u), DisableKeepAlives: true},
		Timeout:   3 * time.Second,
	}
}

func assertEcho(t *testing.T, c net.Conn, msg string) {
	t.Helper()
	_ = c.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := io.WriteString(c, msg); err != nil {
		t.Fatalf("write %q: %v", msg, err)
	}
	got := make([]byte, len(msg))
	if _, err := io.ReadFull(c, got); err != nil {
		t.Fatalf("read %q: %v", msg, err)
	}
	if string(got) != msg {
		t.Fatalf("echo = %q, want %q", string(got), msg)
	}
}
