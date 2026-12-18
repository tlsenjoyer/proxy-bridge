package sub_test

import (
	"context"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/tlsenjoyer/proxy-bridge/internal/sub"
)

func TestFetchAndSelectBridges(t *testing.T) {
	yamlBody := `
port: 7890
proxies:
  - name: "b2"
    type: socks5
    server: 127.0.0.1
    port: 10002
    udp: true
  - name: "unused"
    type: socks5
    server: 127.0.0.1
    port: 10003
  - name: "b1"
    type: socks5
    server: 127.0.0.1
    port: 10001
    udp: true
proxy-groups:
  - name: auto
    type: select
    proxies: ["unused"]
rules:
  - MATCH,unused
`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(yamlBody))
	}))
	defer srv.Close()

	parsed, err := sub.Fetch(context.Background(), srv.Client(), srv.URL+"/secret-sub-token")
	if err != nil {
		t.Fatalf("Fetch failed: %v", err)
	}

	selected, missing := sub.SelectBridges(parsed, []string{"b1", "missing-bridge", "b2"})
	if len(missing) != 1 || missing[0] != "missing-bridge" {
		t.Fatalf("missing = %v, want [missing-bridge]", missing)
	}
	if len(selected) != 2 {
		t.Fatalf("selected len = %d, want 2", len(selected))
	}
	if selected[0]["name"] != "b1" || selected[1]["name"] != "b2" {
		t.Fatalf("bridge order not preserved: got %v, %v", selected[0]["name"], selected[1]["name"])
	}

	reservedSelected, reservedMissing := sub.SelectBridges(parsed, []string{"DIRECT", "b1"})
	if len(reservedSelected) != 1 || reservedSelected[0]["name"] != "b1" || len(reservedMissing) != 1 || reservedMissing[0] != "DIRECT" {
		t.Fatalf("expected reserved DIRECT to be excluded, got selected=%v missing=%v", reservedSelected, reservedMissing)
	}
}

func TestFetchRejectsNonYAMLBase64MissingProxiesAndRedactsURL(t *testing.T) {
	b64 := base64.StdEncoding.EncodeToString([]byte("ss://YWVzLTEyOC1nY206cGFzcw@1.2.3.4:8388#node1"))

	cases := []struct {
		name   string
		status int
		body   string
	}{
		{"base64 subscription", http.StatusOK, b64},
		{"html page", http.StatusOK, "<html><body>not yaml</body></html>"},
		{"yaml without proxies", http.StatusOK, "port: 7890\nrules:\n  - MATCH,DIRECT\n"},
		{"yaml proxies not a list", http.StatusOK, "proxies: invalid\n"},
		{"http 500", http.StatusInternalServerError, "error"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(tc.status)
				_, _ = w.Write([]byte(tc.body))
			}))
			defer srv.Close()

			secretPath := "/super-secret-sub-token-xyz"
			_, err := sub.Fetch(context.Background(), srv.Client(), srv.URL+secretPath)
			if err == nil {
				t.Fatalf("expected error for %s", tc.name)
			}
			if strings.Contains(err.Error(), "super-secret-sub-token-xyz") {
				t.Fatalf("error leaked subscription URL: %v", err)
			}
		})
	}

	// Also verify network error does not leak subscription URL.
	secretURL := "http://127.0.0.1:1/super-secret-sub-token-unreachable"
	_, err := sub.Fetch(context.Background(), http.DefaultClient, secretURL)
	if err == nil {
		t.Fatal("expected network error")
	}
	if strings.Contains(err.Error(), "super-secret-sub-token-unreachable") {
		t.Fatalf("network error leaked subscription URL: %v", err)
	}
}

func TestSaveAndLoadFileCache(t *testing.T) {
	yamlBody := []byte(`
proxies:
  - name: "b1"
    type: socks5
    server: 127.0.0.1
    port: 10001
`)
	parsed, err := sub.Parse(yamlBody)
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}

	cachePath := filepath.Join(t.TempDir(), "state", "subscription.yaml")
	if err := sub.SaveFile(cachePath, parsed); err != nil {
		t.Fatalf("SaveFile failed: %v", err)
	}

	if runtime.GOOS != "windows" {
		info, err := os.Stat(cachePath)
		if err != nil {
			t.Fatalf("stat cache: %v", err)
		}
		if info.Mode().Perm() != 0o600 {
			t.Fatalf("cache file perm = %04o, want 0600", info.Mode().Perm())
		}
		dirInfo, err := os.Stat(filepath.Dir(cachePath))
		if err != nil {
			t.Fatalf("stat cache dir: %v", err)
		}
		if dirInfo.Mode().Perm() != 0o700 {
			t.Fatalf("cache dir perm = %04o, want 0700", dirInfo.Mode().Perm())
		}
	}

	loaded, err := sub.LoadFile(cachePath)
	if err != nil {
		t.Fatalf("LoadFile failed: %v", err)
	}
	selected, missing := sub.SelectBridges(loaded, []string{"b1"})
	if len(missing) != 0 || len(selected) != 1 || selected[0]["name"] != "b1" {
		t.Fatalf("unexpected bridges from cache: selected=%v missing=%v", selected, missing)
	}

	badPath := filepath.Join(t.TempDir(), "bad.yaml")
	if err := os.WriteFile(badPath, []byte("bm90LXlhbWw="), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := sub.LoadFile(badPath); err == nil {
		t.Fatalf("expected LoadFile to reject Base64/non-YAML cache")
	}

	if _, err := sub.LoadFile(filepath.Join(t.TempDir(), "missing.yaml")); err == nil {
		t.Fatalf("expected LoadFile to fail on missing file")
	}
}

func TestSelectBridgesStripsRoutingKeysAndRejectsGeneratedNames(t *testing.T) {
	parsed, err := sub.Parse([]byte(`
proxies:
  - name: "b1"
    type: socks5
    server: 127.0.0.1
    port: 10001
    dialer-proxy: "other"
    interface-name: "eth0"
    routing-mark: 7
    udp: true
  - name: "bridges"
    type: socks5
    server: 127.0.0.1
    port: 10002
  - name: "gate-slot-1"
    type: socks5
    server: 127.0.0.1
    port: 10003
  - name: "Exit-slot-1"
    type: socks5
    server: 127.0.0.1
    port: 10004
`))
	if err != nil {
		t.Fatal(err)
	}

	selected, missing := sub.SelectBridges(parsed, []string{"b1", "bridges", "gate-slot-1", "Exit-slot-1"})
	if len(selected) != 1 || selected[0]["name"] != "b1" {
		t.Fatalf("selected = %v, want only b1", selected)
	}
	if len(missing) != 3 {
		t.Fatalf("missing = %v, want the three names that collide with generated groups/proxies", missing)
	}
	for _, key := range []string{"dialer-proxy", "interface-name", "routing-mark"} {
		if _, ok := selected[0][key]; ok {
			t.Fatalf("routing key %q must be stripped from provider node, got %v", key, selected[0])
		}
	}
	if selected[0]["udp"] != true || selected[0]["server"] != "127.0.0.1" {
		t.Fatalf("node parameters must be kept, got %v", selected[0])
	}
	if _, ok := parsed.Proxies[0]["dialer-proxy"]; !ok {
		t.Fatal("selecting bridges must not mutate the cached subscription")
	}
}

func TestFetchSendsCustomUserAgent(t *testing.T) {
	var got string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r.Header.Get("User-Agent")
		_, _ = w.Write([]byte("proxies: []\n"))
	}))
	defer srv.Close()

	if _, err := sub.Fetch(context.Background(), srv.Client(), srv.URL); err != nil {
		t.Fatalf("Fetch failed: %v", err)
	}
	if got != "proxy-bridge (mihomo)" {
		t.Fatalf("User-Agent = %q, want %q", got, "proxy-bridge (mihomo)")
	}
}
