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

func TestStartDoesNotRaceInitialSlotRequest(t *testing.T) {
	mihomoBin := os.Getenv("PROXY_BRIDGE_MIHOMO_BIN")
	if mihomoBin == "" {
		t.Skip("PROXY_BRIDGE_MIHOMO_BIN not set")
	}

	targetSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("OK"))
	}))
	defer targetSrv.Close()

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

	for iter := 0; iter < 10; iter++ {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		slotPort := ln.Addr().(*net.TCPAddr).Port
		_ = ln.Close()

		cfg := &config.Config{
			BridgeCheck: config.BridgeCheckConfig{
				URL:      healthSrv.URL + "/health",
				Interval: 1 * time.Second,
			},
			Slots: []config.SlotConfig{
				{
					Name:    "slot-1",
					Port:    slotPort,
					Country: "US",
					ParsedEgress: config.EgressProxy{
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
		yamlBytes, err := mihomo.BuildConfig(cfg, bridges, ctrlAddr, secret)
		if err != nil {
			t.Fatal(err)
		}

		slotAddr := fmt.Sprintf("127.0.0.1:%d", slotPort)
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		proc, err := mihomo.Start(ctx, mihomo.StartOptions{
			BinaryPath:     mihomoBin,
			WorkDir:        t.TempDir(),
			ConfigYAML:     yamlBytes,
			ControllerAddr: ctrlAddr,
			Secret:         secret,
			ListenAddrs:    []string{slotAddr},
			ReadyTimeout:   10 * time.Second,
		})
		if err != nil {
			cancel()
			t.Fatalf("iter %d Start failed: %v", iter, err)
		}

		proxyURL, _ := url.Parse("http://" + slotAddr)
		client := &http.Client{
			Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL), DisableKeepAlives: true},
			Timeout:   3 * time.Second,
		}
		resp, err := client.Get(targetSrv.URL)
		if err != nil || resp.StatusCode != http.StatusOK {
			code := 0
			if resp != nil {
				code = resp.StatusCode
				_, _ = io.ReadAll(resp.Body)
				_ = resp.Body.Close()
			}
			out := proc.Output()
			_ = proc.Stop(2 * time.Second)
			cancel()
			t.Fatalf("iter %d immediate request failed: err=%v status=%d output:\n%s", iter, err, code, out)
		}
		_ = resp.Body.Close()
		_ = proc.Stop(2 * time.Second)
		cancel()
	}
}
