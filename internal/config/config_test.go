package config_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/tlsenjoyer/proxy-bridge/internal/config"
)

func TestParseExitProxyAllSchemesAndForms(t *testing.T) {
	cases := []struct {
		name     string
		raw      string
		scheme   string
		host     string
		port     int
		username string
		password string
		redacted string
	}{
		{
			name:     "socks5 user:pass@host:port",
			raw:      "socks5://alice:s3cr3t@10.0.0.1:1080",
			scheme:   "socks5",
			host:     "10.0.0.1",
			port:     1080,
			username: "alice",
			password: "s3cr3t",
			redacted: "socks5://10.0.0.1:1080",
		},
		{
			name:     "socks5 host:port:user:pass",
			raw:      "socks5://10.0.0.2:1081:bob:p@ss:word",
			scheme:   "socks5",
			host:     "10.0.0.2",
			port:     1081,
			username: "bob",
			password: "p@ss:word",
			redacted: "socks5://10.0.0.2:1081",
		},
		{
			name:     "socks5 host:port",
			raw:      "socks5://proxy.example.com:1082",
			scheme:   "socks5",
			host:     "proxy.example.com",
			port:     1082,
			redacted: "socks5://proxy.example.com:1082",
		},
		{
			name:     "http user:pass@host:port",
			raw:      "http://u1:p1@127.0.0.1:3128",
			scheme:   "http",
			host:     "127.0.0.1",
			port:     3128,
			username: "u1",
			password: "p1",
			redacted: "http://127.0.0.1:3128",
		},
		{
			name:     "http host:port:user:pass",
			raw:      "http://127.0.0.1:3129:u2:p2",
			scheme:   "http",
			host:     "127.0.0.1",
			port:     3129,
			username: "u2",
			password: "p2",
			redacted: "http://127.0.0.1:3129",
		},
		{
			name:     "http host:port",
			raw:      "http://127.0.0.1:3130",
			scheme:   "http",
			host:     "127.0.0.1",
			port:     3130,
			redacted: "http://127.0.0.1:3130",
		},
		{
			name:     "https user:pass@host:port",
			raw:      "https://u3:p3@edge.example.net:8443",
			scheme:   "https",
			host:     "edge.example.net",
			port:     8443,
			username: "u3",
			password: "p3",
			redacted: "https://edge.example.net:8443",
		},
		{
			name:     "https host:port:user:pass",
			raw:      "https://edge.example.net:8444:u4:p4",
			scheme:   "https",
			host:     "edge.example.net",
			port:     8444,
			username: "u4",
			password: "p4",
			redacted: "https://edge.example.net:8444",
		},
		{
			name:     "https host:port",
			raw:      "https://edge.example.net:8445",
			scheme:   "https",
			host:     "edge.example.net",
			port:     8445,
			redacted: "https://edge.example.net:8445",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := config.ParseExitProxy(tc.raw)
			if err != nil {
				t.Fatalf("ParseExitProxy(%q) error: %v", tc.raw, err)
			}
			if got.Scheme != tc.scheme || got.Host != tc.host || got.Port != tc.port ||
				got.Username != tc.username || got.Password != tc.password {
				t.Fatalf("parsed mismatch: got %+v", got)
			}
			if got.Redacted() != tc.redacted {
				t.Fatalf("Redacted() = %q, want %q", got.Redacted(), tc.redacted)
			}
		})
	}
}

func TestParseExitProxyRejectsInvalidAndDoesNotLeakSecrets(t *testing.T) {
	badInputs := []struct {
		name   string
		raw    string
		secret string
	}{
		{"missing scheme host:port", "10.0.0.1:1080", ""},
		{"missing scheme with creds", "secretuser:secretpass@10.0.0.1:1080", "secretpass"},
		{"missing scheme host:port:user:pass", "10.0.0.1:1080:secretuser:secretpass", "secretpass"},
		{"unsupported scheme", "ftp://secretuser:secretpass@10.0.0.1:21", "secretpass"},
		{"invalid port", "socks5://secretuser:secretpass@10.0.0.1:99999", "secretpass"},
		{"missing port", "socks5://secretuser:secretpass@10.0.0.1", "secretpass"},
		{"incomplete user:pass form", "socks5://10.0.0.1:1080:secretuser", "secretuser"},
	}

	for _, tc := range badInputs {
		t.Run(tc.name, func(t *testing.T) {
			_, err := config.ParseExitProxy(tc.raw)
			if err == nil {
				t.Fatalf("expected error for %s", tc.name)
			}
			if tc.secret != "" && strings.Contains(err.Error(), tc.secret) {
				t.Fatalf("error leaked secret %q: %v", tc.secret, err)
			}
		})
	}
}

func TestLoadAndValidateConfig(t *testing.T) {
	validYAML := `
subscription:
  url: "https://sub.example.com/secret-token-123"
bridges:
  - "bridge-a"
  - "bridge-b"
slots:
  - name: "slot-1"
    port: 20001
    exit_proxy: "socks5://u1:p1@127.0.0.1:30001"
    country: "us"
  - name: "slot-2"
    port: 20002
    exit_proxy: "http://127.0.0.1:30002:u2:p2"
    country: "DE"
`
	cfgPath := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(cfgPath, []byte(validYAML), 0o600); err != nil {
		t.Fatal(err)
	}

	cfg, err := config.LoadFile(cfgPath)
	if err != nil {
		t.Fatalf("LoadFile valid failed: %v", err)
	}
	if len(cfg.Slots) != 2 {
		t.Fatalf("slots len = %d, want 2", len(cfg.Slots))
	}
	if cfg.Slots[0].Country != "US" {
		t.Fatalf("country normalization failed: got %q", cfg.Slots[0].Country)
	}
	if cfg.Subscription.RefreshInterval <= 0 || cfg.BridgeCheck.Interval <= 0 || cfg.CountryCheck.Interval <= 0 {
		t.Fatalf("expected positive default intervals, got sub=%v bridge=%v country=%v",
			cfg.Subscription.RefreshInterval, cfg.BridgeCheck.Interval, cfg.CountryCheck.Interval)
	}
	if cfg.BridgeCheck.URL != config.DefaultBridgeCheckURL {
		t.Fatalf("BridgeCheck.URL = %q, want default %q", cfg.BridgeCheck.URL, config.DefaultBridgeCheckURL)
	}
	if len(cfg.CountryCheck.Services) != 2 ||
		cfg.CountryCheck.Services[0] != config.DefaultGeoService1 ||
		cfg.CountryCheck.Services[1] != config.DefaultGeoService2 {
		t.Fatalf("CountryCheck.Services = %v, want defaults [%s %s]",
			cfg.CountryCheck.Services, config.DefaultGeoService1, config.DefaultGeoService2)
	}
	if cfg.CountryCheck.Interval != config.DefaultCountryCheckInt {
		t.Fatalf("CountryCheck.Interval = %v, want %v", cfg.CountryCheck.Interval, config.DefaultCountryCheckInt)
	}

	customBridgeCheckYAML := `
subscription:
  url: "https://sub.example.com/tok"
bridges:
  - "bridge-a"
bridge_check:
  url: "http://127.0.0.1:18080/health"
  interval: "2s"
slots:
  - name: "slot-1"
    port: 20001
    exit_proxy: "socks5://127.0.0.1:30001"
    country: "US"
`
	customCfg, err := config.Parse([]byte(customBridgeCheckYAML))
	if err != nil {
		t.Fatalf("Parse custom bridge_check failed: %v", err)
	}
	if customCfg.BridgeCheck.URL != "http://127.0.0.1:18080/health" {
		t.Fatalf("BridgeCheck.URL = %q, want custom URL", customCfg.BridgeCheck.URL)
	}
	if customCfg.BridgeCheck.Interval.Seconds() != 2 {
		t.Fatalf("BridgeCheck.Interval = %v, want 2s", customCfg.BridgeCheck.Interval)
	}

	invalidCases := []struct {
		name      string
		yaml      string
		noLeakStr string
	}{
		{
			name: "duplicate slot port",
			yaml: `
subscription:
  url: "https://sub.example.com/tok"
slots:
  - name: "s1"
    port: 20001
    exit_proxy: "socks5://127.0.0.1:30001"
    country: "US"
  - name: "s2"
    port: 20001
    exit_proxy: "socks5://127.0.0.1:30002"
    country: "DE"
`,
		},
		{
			name: "duplicate slot name",
			yaml: `
subscription:
  url: "https://sub.example.com/tok"
slots:
  - name: "s1"
    port: 20001
    exit_proxy: "socks5://127.0.0.1:30001"
    country: "US"
  - name: "s1"
    port: 20002
    exit_proxy: "socks5://127.0.0.1:30002"
    country: "DE"
`,
		},
		{
			name: "missing subscription url",
			yaml: `
slots:
  - name: "s1"
    port: 20001
    exit_proxy: "socks5://127.0.0.1:30001"
    country: "US"
`,
		},
		{
			name: "missing country",
			yaml: `
subscription:
  url: "https://sub.example.com/tok"
slots:
  - name: "s1"
    port: 20001
    exit_proxy: "socks5://127.0.0.1:30001"
`,
		},
		{
			name: "schemeless exit does not leak password",
			yaml: `
subscription:
  url: "https://sub.example.com/supersecret-sub"
slots:
  - name: "s1"
    port: 20001
    exit_proxy: "myuser:mypassword99@127.0.0.1:30001"
    country: "US"
`,
			noLeakStr: "mypassword99",
		},
		{
			name: "bad subscription scheme does not leak url",
			yaml: `
subscription:
  url: "ftp://sub.example.com/supersecret-sub"
slots:
  - name: "s1"
    port: 20001
    exit_proxy: "socks5://127.0.0.1:30001"
    country: "US"
`,
			noLeakStr: "supersecret-sub",
		},
		{
			name: "zero bridge_check interval",
			yaml: `
subscription:
  url: "https://sub.example.com/tok"
bridge_check:
  interval: "0s"
slots:
  - name: "s1"
    port: 20001
    exit_proxy: "socks5://127.0.0.1:30001"
    country: "US"
`,
		},
		{
			name: "negative bridge_check interval",
			yaml: `
subscription:
  url: "https://sub.example.com/tok"
bridge_check:
  interval: "-5s"
slots:
  - name: "s1"
    port: 20001
    exit_proxy: "socks5://127.0.0.1:30001"
    country: "US"
`,
		},
		{
			name: "invalid bridge_check url scheme",
			yaml: `
subscription:
  url: "https://sub.example.com/tok"
bridge_check:
  url: "ftp://127.0.0.1/health"
slots:
  - name: "s1"
    port: 20001
    exit_proxy: "socks5://127.0.0.1:30001"
    country: "US"
`,
		},
		{
			name: "reserved DIRECT bridge name",
			yaml: `
subscription:
  url: "https://sub.example.com/tok"
bridges:
  - "DIRECT"
slots:
  - name: "s1"
    port: 20001
    exit_proxy: "socks5://127.0.0.1:30001"
    country: "US"
`,
		},
		{
			name: "bridge name colliding with generated bridges group",
			yaml: `
subscription:
  url: "https://sub.example.com/tok"
bridges:
  - "bridges"
slots:
  - name: "s1"
    port: 20001
    exit_proxy: "socks5://127.0.0.1:30001"
    country: "US"
`,
		},
		{
			name: "bridge name colliding with generated gate- prefix",
			yaml: `
subscription:
  url: "https://sub.example.com/tok"
bridges:
  - "gate-s1"
slots:
  - name: "s1"
    port: 20001
    exit_proxy: "socks5://127.0.0.1:30001"
    country: "US"
`,
		},
		{
			name: "bridge name colliding with generated exit- prefix",
			yaml: `
subscription:
  url: "https://sub.example.com/tok"
bridges:
  - "exit-s1"
slots:
  - name: "s1"
    port: 20001
    exit_proxy: "socks5://127.0.0.1:30001"
    country: "US"
`,
		},
		{
			name: "zero country_check interval",
			yaml: `
subscription:
  url: "https://sub.example.com/tok"
country_check:
  interval: "0s"
slots:
  - name: "s1"
    port: 20001
    exit_proxy: "socks5://127.0.0.1:30001"
    country: "US"
`,
		},
		{
			name: "negative country_check interval",
			yaml: `
subscription:
  url: "https://sub.example.com/tok"
country_check:
  interval: "-1m"
slots:
  - name: "s1"
    port: 20001
    exit_proxy: "socks5://127.0.0.1:30001"
    country: "US"
`,
		},
		{
			name: "explicit empty country_check services",
			yaml: `
subscription:
  url: "https://sub.example.com/tok"
country_check:
  services: []
slots:
  - name: "s1"
    port: 20001
    exit_proxy: "socks5://127.0.0.1:30001"
    country: "US"
`,
		},
		{
			name: "only one country_check service",
			yaml: `
subscription:
  url: "https://sub.example.com/tok"
country_check:
  services:
    - "https://api.country.is/"
slots:
  - name: "s1"
    port: 20001
    exit_proxy: "socks5://127.0.0.1:30001"
    country: "US"
`,
		},
		{
			name: "three country_check services",
			yaml: `
subscription:
  url: "https://sub.example.com/tok"
country_check:
  services:
    - "https://api.country.is/"
    - "https://ipinfo.io/json"
    - "https://ifconfig.co/json"
slots:
  - name: "s1"
    port: 20001
    exit_proxy: "socks5://127.0.0.1:30001"
    country: "US"
`,
		},
		{
			name: "invalid country_check service scheme without leaking secret",
			yaml: `
subscription:
  url: "https://sub.example.com/tok"
country_check:
  services:
    - "ftp://geo-user:geo-secret-pw@127.0.0.1/geo"
    - "https://ipinfo.io/json"
slots:
  - name: "s1"
    port: 20001
    exit_proxy: "socks5://127.0.0.1:30001"
    country: "US"
`,
			noLeakStr: "geo-secret-pw",
		},
		{
			name: "country_check service missing host",
			yaml: `
subscription:
  url: "https://sub.example.com/tok"
country_check:
  services:
    - "https:///no-host"
    - "https://ipinfo.io/json"
slots:
  - name: "s1"
    port: 20001
    exit_proxy: "socks5://127.0.0.1:30001"
    country: "US"
`,
		},
		{
			name: "subscription refresh_interval explicitly zero",
			yaml: `
subscription:
  url: "https://sub.example.com/tok"
  refresh_interval: "0s"
slots:
  - name: "s1"
    port: 20001
    exit_proxy: "socks5://127.0.0.1:30001"
    country: "US"
`,
		},
		{
			name: "subscription refresh_interval negative",
			yaml: `
subscription:
  url: "https://sub.example.com/tok"
  refresh_interval: "-1m"
slots:
  - name: "s1"
    port: 20001
    exit_proxy: "socks5://127.0.0.1:30001"
    country: "US"
`,
		},
		{
			name: "subscription unknown field rejected",
			yaml: `
subscription:
  url: "https://sub.example.com/tok"
  unknown_key: true
slots:
  - name: "s1"
    port: 20001
    exit_proxy: "socks5://127.0.0.1:30001"
    country: "US"
`,
		},
	}

	for _, tc := range invalidCases {
		t.Run(tc.name, func(t *testing.T) {
			p := filepath.Join(t.TempDir(), "bad.yaml")
			if err := os.WriteFile(p, []byte(tc.yaml), 0o600); err != nil {
				t.Fatal(err)
			}
			_, err := config.LoadFile(p)
			if err == nil {
				t.Fatalf("expected validation error for %s", tc.name)
			}
			if tc.noLeakStr != "" && strings.Contains(err.Error(), tc.noLeakStr) {
				t.Fatalf("validation error leaked secret %q: %v", tc.noLeakStr, err)
			}
		})
	}
}
