package mihomo_test

import (
	"slices"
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
				ParsedExitProxy: config.ExitProxy{
					Scheme: "socks5",
					Host:   "127.0.0.1",
					Port:   31001,
				},
			},
			{
				Name:    "s2",
				Port:    21002,
				Country: "DE",
				ParsedExitProxy: config.ExitProxy{
					Scheme: "http",
					Host:   "127.0.0.1",
					Port:   31002,
				},
			},
			{
				Name:    "s3",
				Port:    21003,
				Country: "NL",
				ParsedExitProxy: config.ExitProxy{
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

	probe := mihomo.ProbeConfig{Port: 29000, Secret: "probe-secret-123"}
	raw, err := mihomo.BuildConfig(cfg, bridges, "127.0.0.1:19090", "secret123", probe)
	if err != nil {
		t.Fatalf("BuildConfig failed: %v", err)
	}

	if strings.Contains(strings.ToUpper(string(raw)), "DIRECT") {
		t.Fatalf("generated mihomo config must never contain DIRECT:\n%s", string(raw))
	}

	var parsed struct {
		Listeners []struct {
			Name   string `yaml:"name"`
			Type   string `yaml:"type"`
			Listen string `yaml:"listen"`
			Port   int    `yaml:"port"`
			UDP    bool   `yaml:"udp"`
			Users  []struct {
				Username string `yaml:"username"`
				Password string `yaml:"password"`
			} `yaml:"users"`
		} `yaml:"listeners"`
		Proxies     []map[string]any `yaml:"proxies"`
		ProxyGroups []struct {
			Name     string   `yaml:"name"`
			Type     string   `yaml:"type"`
			URL      string   `yaml:"url"`
			Interval int      `yaml:"interval"`
			Lazy     *bool    `yaml:"lazy"`
			Proxies  []string `yaml:"proxies"`
		} `yaml:"proxy-groups"`
		Rules []string `yaml:"rules"`
	}
	if err := yaml.Unmarshal(raw, &parsed); err != nil {
		t.Fatalf("unmarshal generated yaml: %v", err)
	}

	// Verify listeners: 3 slots + internal-probe with users (not authentication).
	var foundProbe bool
	for _, ln := range parsed.Listeners {
		if ln.Name == "internal-probe" {
			foundProbe = true
			if ln.Type != "mixed" || ln.Listen != "127.0.0.1" || ln.Port != 29000 || ln.UDP {
				t.Fatalf("unexpected internal-probe listener: %+v", ln)
			}
			if len(ln.Users) != 3 || ln.Users[0].Username != "probe-s1" || ln.Users[0].Password != "probe-secret-123" {
				t.Fatalf("unexpected internal-probe users: %+v", ln.Users)
			}
		}
	}
	if !foundProbe {
		t.Fatalf("missing internal-probe listener in:\n%s", string(raw))
	}

	if len(parsed.ProxyGroups) != 4 {
		t.Fatalf("proxy-groups len = %d, want 4 (bridges + 3 gates)", len(parsed.ProxyGroups))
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

	// Verify gate-<slot> groups have REJECT at index 0 followed by exit-<slot>.
	for i, s := range cfg.Slots {
		gate := parsed.ProxyGroups[i+1]
		wantName := "gate-" + s.Name
		wantExit := "exit-" + s.Name
		if gate.Name != wantName || gate.Type != "select" {
			t.Fatalf("gate group[%d] = %+v, want name=%s type=select", i, gate, wantName)
		}
		if len(gate.Proxies) != 2 || gate.Proxies[0] != "REJECT" || gate.Proxies[1] != wantExit {
			t.Fatalf("gate %s proxies = %v, want [REJECT %s]", wantName, gate.Proxies, wantExit)
		}
	}

	// Verify rules order: IN-USER probe rules first, then IN-NAME slot rules, then MATCH,REJECT.
	wantRules := []string{
		"IN-USER,probe-s1,exit-s1",
		"IN-USER,probe-s2,exit-s2",
		"IN-USER,probe-s3,exit-s3",
		"IN-NAME,slot-s1,gate-s1",
		"IN-NAME,slot-s2,gate-s2",
		"IN-NAME,slot-s3,gate-s3",
		"MATCH,REJECT",
	}
	if !slices.Equal(parsed.Rules, wantRules) {
		t.Fatalf("rules = %v, want %v", parsed.Rules, wantRules)
	}

	byName := make(map[string]map[string]any, len(parsed.Proxies))
	for _, p := range parsed.Proxies {
		name, _ := p["name"].(string)
		byName[name] = p
	}

	if byName["exit-s1"]["dialer-proxy"] != "bridges" || byName["exit-s1"]["udp"] != true {
		t.Fatalf("exit-s1 unexpected: %+v", byName["exit-s1"])
	}
	if byName["exit-s2"]["dialer-proxy"] != "bridges" || byName["exit-s2"]["udp"] != false {
		t.Fatalf("exit-s2 unexpected: %+v", byName["exit-s2"])
	}
	if byName["exit-s3"]["dialer-proxy"] != "bridges" || byName["exit-s3"]["udp"] != false {
		t.Fatalf("exit-s3 unexpected: %+v", byName["exit-s3"])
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
				ParsedExitProxy: config.ExitProxy{
					Scheme: "socks5",
					Host:   "127.0.0.1",
					Port:   31001,
				},
			},
		},
	}

	probe := mihomo.ProbeConfig{Port: 29001, Secret: "probe-secret-456"}
	raw, err := mihomo.BuildConfig(cfg, nil, "127.0.0.1:19090", "secret123", probe)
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
	if len(parsed.ProxyGroups) != 2 || len(parsed.ProxyGroups[0].Proxies) != 1 || parsed.ProxyGroups[0].Proxies[0] != "REJECT" {
		t.Fatalf("expected bridges group proxies [REJECT], got %+v", parsed.ProxyGroups)
	}
	if parsed.ProxyGroups[1].Name != "gate-s1" || len(parsed.ProxyGroups[1].Proxies) != 2 || parsed.ProxyGroups[1].Proxies[0] != "REJECT" {
		t.Fatalf("expected gate-s1 starting with REJECT, got %+v", parsed.ProxyGroups[1])
	}
	if len(parsed.Proxies) != 1 || parsed.Proxies[0]["dialer-proxy"] != "bridges" {
		t.Fatalf("expected exit proxy to retain dialer-proxy=bridges, got %+v", parsed.Proxies)
	}
}
