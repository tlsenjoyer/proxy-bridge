package mihomo_test

import (
	"strings"
	"testing"
	"time"

	"github.com/tlsenjoyer/proxy-bridge/internal/config"
	"github.com/tlsenjoyer/proxy-bridge/internal/mihomo"
	"gopkg.in/yaml.v3"
)

func TestBuildConfigOrderedBridgesZeroDirectAndUDPPolicy(t *testing.T) {
	cfg := &config.Config{
		BridgeCheck: config.BridgeCheckConfig{
			URL:      "http://127.0.0.1:19999/health",
			Interval: 2 * time.Second,
		},
		Slots: []config.SlotConfig{
			{
				Name:    "s1",
				Port:    21001,
				Country: "US",
				ParsedEgress: config.EgressProxy{
					Scheme: "socks5",
					Host:   "127.0.0.1",
					Port:   31001,
				},
			},
			{
				Name:    "s2",
				Port:    21002,
				Country: "DE",
				ParsedEgress: config.EgressProxy{
					Scheme: "http",
					Host:   "127.0.0.1",
					Port:   31002,
				},
			},
			{
				Name:           "s3",
				Port:           21003,
				Country:        "NL",
				SkipCertVerify: true,
				ParsedEgress: config.EgressProxy{
					Scheme: "https",
					Host:   "127.0.0.1",
					Port:   31003,
				},
			},
		},
	}

	bridges := []map[string]any{
		{"name": "b-second", "type": "socks5", "server": "127.0.0.1", "port": 10002, "udp": true},
		{"name": "b-first", "type": "socks5", "server": "127.0.0.1", "port": 10001, "udp": false},
	}

	raw, err := mihomo.BuildConfig(cfg, bridges, "127.0.0.1:19090", "secret123")
	if err != nil {
		t.Fatalf("BuildConfig failed: %v", err)
	}

	if strings.Contains(strings.ToUpper(string(raw)), "DIRECT") {
		t.Fatalf("generated mihomo config must never contain DIRECT:\n%s", string(raw))
	}

	var parsed struct {
		Proxies     []map[string]any `yaml:"proxies"`
		ProxyGroups []struct {
			Name     string   `yaml:"name"`
			Type     string   `yaml:"type"`
			URL      string   `yaml:"url"`
			Interval int      `yaml:"interval"`
			Lazy     *bool    `yaml:"lazy"`
			Proxies  []string `yaml:"proxies"`
		} `yaml:"proxy-groups"`
	}
	if err := yaml.Unmarshal(raw, &parsed); err != nil {
		t.Fatalf("unmarshal generated yaml: %v", err)
	}

	if len(parsed.ProxyGroups) != 1 {
		t.Fatalf("proxy-groups len = %d, want 1", len(parsed.ProxyGroups))
	}
	bg := parsed.ProxyGroups[0]
	if bg.Name != "bridges" || bg.Type != "fallback" {
		t.Fatalf("unexpected bridges group: %+v", bg)
	}
	if bg.URL != "http://127.0.0.1:19999/health" || bg.Interval != 2 {
		t.Fatalf("unexpected bridge check settings: url=%q interval=%d", bg.URL, bg.Interval)
	}
	if bg.Lazy == nil || *bg.Lazy {
		t.Fatalf("expected bridges fallback group to set lazy: false, got %v", bg.Lazy)
	}
	if len(bg.Proxies) != 2 || bg.Proxies[0] != "b-second" || bg.Proxies[1] != "b-first" {
		t.Fatalf("bridges order = %v, want [b-second b-first]", bg.Proxies)
	}

	byName := make(map[string]map[string]any, len(parsed.Proxies))
	for _, p := range parsed.Proxies {
		name, _ := p["name"].(string)
		byName[name] = p
	}

	if byName["egress-s1"]["dialer-proxy"] != "bridges" || byName["egress-s1"]["udp"] != true {
		t.Fatalf("egress-s1 unexpected: %+v", byName["egress-s1"])
	}
	if byName["egress-s2"]["dialer-proxy"] != "bridges" || byName["egress-s2"]["udp"] != false {
		t.Fatalf("egress-s2 unexpected: %+v", byName["egress-s2"])
	}
	if byName["egress-s3"]["dialer-proxy"] != "bridges" || byName["egress-s3"]["udp"] != false {
		t.Fatalf("egress-s3 unexpected: %+v", byName["egress-s3"])
	}
}

func TestBuildConfigZeroBridgesRoutesToRejectAndKeepsDialerProxy(t *testing.T) {
	cfg := &config.Config{
		BridgeCheck: config.BridgeCheckConfig{
			URL:      "http://127.0.0.1:19999/health",
			Interval: 2 * time.Second,
		},
		Slots: []config.SlotConfig{
			{
				Name:    "s1",
				Port:    21001,
				Country: "US",
				ParsedEgress: config.EgressProxy{
					Scheme: "socks5",
					Host:   "127.0.0.1",
					Port:   31001,
				},
			},
		},
	}

	raw, err := mihomo.BuildConfig(cfg, nil, "127.0.0.1:19090", "secret123")
	if err != nil {
		t.Fatalf("BuildConfig failed: %v", err)
	}
	if strings.Contains(strings.ToUpper(string(raw)), "DIRECT") {
		t.Fatalf("generated mihomo config must never contain DIRECT:\n%s", string(raw))
	}

	var parsed struct {
		Proxies     []map[string]any `yaml:"proxies"`
		ProxyGroups []struct {
			Name    string   `yaml:"name"`
			Proxies []string `yaml:"proxies"`
		} `yaml:"proxy-groups"`
	}
	if err := yaml.Unmarshal(raw, &parsed); err != nil {
		t.Fatalf("unmarshal generated yaml: %v", err)
	}
	if len(parsed.ProxyGroups) != 1 || len(parsed.ProxyGroups[0].Proxies) != 1 || parsed.ProxyGroups[0].Proxies[0] != "REJECT" {
		t.Fatalf("expected bridges group proxies [REJECT], got %+v", parsed.ProxyGroups)
	}
	if len(parsed.Proxies) != 1 || parsed.Proxies[0]["dialer-proxy"] != "bridges" {
		t.Fatalf("expected egress proxy to retain dialer-proxy=bridges, got %+v", parsed.Proxies)
	}
}
