package e2e_test

import (
	"bufio"
	"context"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tlsenjoyer/proxy-bridge/internal/mihomo"
	"github.com/tlsenjoyer/proxy-bridge/internal/testkit"
)

func buildProxyBridgeBinary(t *testing.T, outDir string) string {
	t.Helper()
	binName := "proxy-bridge"
	if runtime.GOOS == "windows" {
		binName += ".exe"
	}
	if outDir == "" {
		outDir = t.TempDir()
	}
	outPath := filepath.Join(outDir, binName)
	cmd := exec.Command("go", "build", "-o", outPath, "../cmd/proxy-bridge")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("build proxy-bridge: %v\n%s", err, string(out))
	}
	return outPath
}

func findMihomoBinary(t *testing.T) string {
	t.Helper()
	if v := os.Getenv("PROXY_BRIDGE_MIHOMO_BIN"); v != "" {
		if info, err := os.Stat(v); err == nil && !info.IsDir() {
			return v
		}
		t.Fatalf("PROXY_BRIDGE_MIHOMO_BIN=%q does not exist or is a directory", v)
	}
	name := "proxy-bridge-mihomo"
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	candidates := []string{
		filepath.Join("..", "bin", name),
		filepath.Join("..", name),
	}
	for _, c := range candidates {
		if info, err := os.Stat(c); err == nil && !info.IsDir() {
			abs, _ := filepath.Abs(c)
			return abs
		}
	}
	if p, err := exec.LookPath(name); err == nil {
		return p
	}
	t.Fatalf("proxy-bridge-mihomo binary not found; set PROXY_BRIDGE_MIHOMO_BIN or run cmd/fetch-mihomo")
	return ""
}

func reserveFreeLoopbackPorts(t *testing.T, n int) []int {
	t.Helper()
	lns := make([]net.Listener, 0, n)
	ports := make([]int, 0, n)
	for i := 0; i < n; i++ {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			for _, l := range lns {
				_ = l.Close()
			}
			t.Fatalf("reserve port: %v", err)
		}
		lns = append(lns, ln)
		ports = append(ports, ln.Addr().(*net.TCPAddr).Port)
	}
	for _, l := range lns {
		_ = l.Close()
	}
	return ports
}

func copyFileExec(t *testing.T, src, dst string) {
	t.Helper()
	data, err := os.ReadFile(src)
	if err != nil {
		t.Fatalf("read %s: %v", src, err)
	}
	mode := os.FileMode(0o755)
	if err := os.WriteFile(dst, data, mode); err != nil {
		t.Fatalf("write %s: %v", dst, err)
	}
}

func TestCheckSubcommand(t *testing.T) {
	bin := buildProxyBridgeBinary(t, "")
	dir := t.TempDir()

	validPath := filepath.Join(dir, "valid.yaml")
	validCfg := `
subscription:
  url: "https://example.com/sub-secret"
bridges:
  - "b1"
slots:
  - name: "slot-1"
    port: 21001
    exit_proxy: "socks5://user:pass@127.0.0.1:31001"
    country: "US"
`
	if err := os.WriteFile(validPath, []byte(validCfg), 0o600); err != nil {
		t.Fatal(err)
	}

	out, err := exec.Command(bin, "check", "--config", validPath).CombinedOutput()
	if err != nil {
		t.Fatalf("check valid failed: %v\n%s", err, string(out))
	}
	if strings.Contains(string(out), "pass") || strings.Contains(string(out), "sub-secret") {
		t.Fatalf("check output leaked secrets: %s", string(out))
	}

	badPath := filepath.Join(dir, "bad.yaml")
	badCfg := `
subscription:
  url: "https://example.com/very-secret-sub-url"
slots:
  - name: "slot-1"
    port: 21001
    exit_proxy: "baduser:badsecret999@127.0.0.1:31001"
    country: "US"
`
	if err := os.WriteFile(badPath, []byte(badCfg), 0o600); err != nil {
		t.Fatal(err)
	}

	out, err = exec.Command(bin, "check", "--config", badPath).CombinedOutput()
	if err == nil {
		t.Fatalf("expected check to fail on schemeless exit, output:\n%s", string(out))
	}
	if strings.Contains(string(out), "badsecret999") || strings.Contains(string(out), "very-secret-sub-url") {
		t.Fatalf("check error leaked secret: %s", string(out))
	}

	badBridgeCheckPath := filepath.Join(dir, "bad-bridge-check.yaml")
	badBridgeCheckCfg := `
subscription:
  url: "https://example.com/sub"
bridge_check:
  url: "http://127.0.0.1:18080/health"
  interval: "0s"
slots:
  - name: "slot-1"
    port: 21001
    exit_proxy: "socks5://127.0.0.1:31001"
    country: "US"
`
	if err := os.WriteFile(badBridgeCheckPath, []byte(badBridgeCheckCfg), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err = exec.Command(bin, "check", "--config", badBridgeCheckPath).CombinedOutput(); err == nil {
		t.Fatalf("expected check to fail on non-positive bridge_check.interval, output:\n%s", string(out))
	}

	badGeoPath := filepath.Join(dir, "bad-geo.yaml")
	badGeoCfg := `
subscription:
  url: "https://example.com/sub"
country_check:
  services:
    - "ftp://geo-u:geo-secret-pw@127.0.0.1/only-one"
slots:
  - name: "slot-1"
    port: 21001
    exit_proxy: "socks5://127.0.0.1:31001"
    country: "US"
`
	if err := os.WriteFile(badGeoPath, []byte(badGeoCfg), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err = exec.Command(bin, "check", "--config", badGeoPath).CombinedOutput(); err == nil {
		t.Fatalf("expected check to fail on invalid country_check.services, output:\n%s", string(out))
	} else if strings.Contains(string(out), "geo-secret-pw") {
		t.Fatalf("check error leaked geo service secret: %s", string(out))
	}
}

func TestRunE2EProtocolsSchemesFormsLoopbackAndCounters(t *testing.T) {
	binDir := t.TempDir()
	bin := buildProxyBridgeBinary(t, binDir)
	mihomoSrc := findMihomoBinary(t)

	// Place proxy-bridge-mihomo alongside proxy-bridge to verify default sibling binary discovery.
	siblingName := "proxy-bridge-mihomo"
	if runtime.GOOS == "windows" {
		siblingName += ".exe"
	}
	copyFileExec(t, mihomoSrc, filepath.Join(binDir, siblingName))

	// 1. Target HTTP server
	var targetHits atomic.Int64
	targetSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		targetHits.Add(1)
		_, _ = fmt.Fprintf(w, "TARGET_OK:%s", r.URL.Path)
	}))
	defer targetSrv.Close()

	targetURL, _ := url.Parse(targetSrv.URL)
	targetHost, targetPortStr, _ := net.SplitHostPort(targetURL.Host)
	targetPort, _ := strconv.Atoi(targetPortStr)

	// 2. Local SOCKS5 bridge with counters
	bridge, err := testkit.StartSOCKS5Proxy("bridgeu", "bridgep")
	if err != nil {
		t.Fatalf("start bridge: %v", err)
	}
	defer bridge.Close()
	bridgeHost, bridgePort := bridge.HostPort()

	// 3. Local exit proxies (SOCKS5/HTTP/HTTPS, with and without auth)
	egSocksAuth, err := testkit.StartSOCKS5Proxy("s5u", "s5p")
	if err != nil {
		t.Fatal(err)
	}
	defer egSocksAuth.Close()

	egSocksNoAuth, err := testkit.StartSOCKS5Proxy("", "")
	if err != nil {
		t.Fatal(err)
	}
	defer egSocksNoAuth.Close()

	egHTTPAuth, err := testkit.StartHTTPProxy("hu", "hp", false)
	if err != nil {
		t.Fatal(err)
	}
	defer egHTTPAuth.Close()

	egHTTPNoAuth, err := testkit.StartHTTPProxy("", "", false)
	if err != nil {
		t.Fatal(err)
	}
	defer egHTTPNoAuth.Close()

	egHTTPSAuth, err := testkit.StartHTTPProxy("hsu", "hsp", true)
	if err != nil {
		t.Fatal(err)
	}
	defer egHTTPSAuth.Close()

	egHTTPSNoAuth, err := testkit.StartHTTPProxy("", "", true)
	if err != nil {
		t.Fatal(err)
	}
	defer egHTTPSNoAuth.Close()

	// 4. Local HTTP subscription server with explicit proxies + decoy rules/proxy-groups (must be ignored)
	subYAML := fmt.Sprintf(`
proxies:
  - name: "bridge-main"
    type: socks5
    server: %s
    port: %d
    username: bridgeu
    password: bridgep
    udp: true
proxy-groups:
  - name: "sub-group"
    type: select
    proxies:
      - REJECT
rules:
  - MATCH,REJECT
`, bridgeHost, bridgePort)

	subSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(subYAML))
	}))
	defer subSrv.Close()

	healthSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer healthSrv.Close()

	geo1 := testkit.StartGeoServer(testkit.GeoRule{IP: "203.0.113.10", Country: "US"})
	defer geo1.Close()
	geo2 := testkit.StartGeoServer(testkit.GeoRule{IP: "203.0.113.10", Country: "US"})
	defer geo2.Close()

	// 5. Config covering all 3 schemes (socks5, http, https) and all 3 forms
	slotPorts := reserveFreeLoopbackPorts(t, 9)
	type slotSpec struct {
		name          string
		port          int
		exit          string
		verifyCounter func() (reqs int64, auth int64)
		expectAuth    bool
	}
	slots := []slotSpec{
		{
			name: "s1-socks5-userat",
			port: slotPorts[0],
			exit: fmt.Sprintf("socks5://s5u:s5p@%s", egSocksAuth.Addr()),
			verifyCounter: func() (int64, int64) {
				return egSocksAuth.ConnectCount.Load(), egSocksAuth.AuthCount.Load()
			},
			expectAuth: true,
		},
		{
			name: "s2-socks5-hostauth",
			port: slotPorts[1],
			exit: fmt.Sprintf("socks5://%s:s5u:s5p", egSocksAuth.Addr()),
			verifyCounter: func() (int64, int64) {
				return egSocksAuth.ConnectCount.Load(), egSocksAuth.AuthCount.Load()
			},
			expectAuth: true,
		},
		{
			name: "s3-socks5-noauth",
			port: slotPorts[2],
			exit: fmt.Sprintf("socks5://%s", egSocksNoAuth.Addr()),
			verifyCounter: func() (int64, int64) {
				return egSocksNoAuth.ConnectCount.Load(), 0
			},
		},
		{
			name: "s4-http-userat",
			port: slotPorts[3],
			exit: fmt.Sprintf("http://hu:hp@%s", egHTTPAuth.Addr()),
			verifyCounter: func() (int64, int64) {
				return egHTTPAuth.RequestCount.Load(), egHTTPAuth.AuthCount.Load()
			},
			expectAuth: true,
		},
		{
			name: "s5-http-hostauth",
			port: slotPorts[4],
			exit: fmt.Sprintf("http://%s:hu:hp", egHTTPAuth.Addr()),
			verifyCounter: func() (int64, int64) {
				return egHTTPAuth.RequestCount.Load(), egHTTPAuth.AuthCount.Load()
			},
			expectAuth: true,
		},
		{
			name: "s6-http-noauth",
			port: slotPorts[5],
			exit: fmt.Sprintf("http://%s", egHTTPNoAuth.Addr()),
			verifyCounter: func() (int64, int64) {
				return egHTTPNoAuth.RequestCount.Load(), 0
			},
		},
		{
			name: "s7-https-userat",
			port: slotPorts[6],
			exit: fmt.Sprintf("https://hsu:hsp@%s", egHTTPSAuth.Addr()),
			verifyCounter: func() (int64, int64) {
				return egHTTPSAuth.RequestCount.Load(), egHTTPSAuth.AuthCount.Load()
			},
			expectAuth: true,
		},
		{
			name: "s8-https-hostauth",
			port: slotPorts[7],
			exit: fmt.Sprintf("https://%s:hsu:hsp", egHTTPSAuth.Addr()),
			verifyCounter: func() (int64, int64) {
				return egHTTPSAuth.RequestCount.Load(), egHTTPSAuth.AuthCount.Load()
			},
			expectAuth: true,
		},
		{
			name: "s9-https-noauth",
			port: slotPorts[8],
			exit: fmt.Sprintf("https://%s", egHTTPSNoAuth.Addr()),
			verifyCounter: func() (int64, int64) {
				return egHTTPSNoAuth.RequestCount.Load(), 0
			},
		},
	}

	var cfgBuilder strings.Builder
	cfgBuilder.WriteString(fmt.Sprintf("subscription:\n  url: %q\nbridges:\n  - \"bridge-main\"\nbridge_check:\n  url: %q\n  interval: \"1s\"\ncountry_check:\n  interval: \"5m\"\n  services:\n    - %q\n    - %q\nslots:\n",
		subSrv.URL+"/sub-secret", healthSrv.URL+"/generate_204", geo1.URL()+"/g1", geo2.URL()+"/g2"))
	for _, s := range slots {
		cfgBuilder.WriteString(fmt.Sprintf("  - name: %q\n    port: %d\n    exit_proxy: %q\n    country: \"US\"\n", s.name, s.port, s.exit))
	}

	workDir := t.TempDir()
	cfgPath := filepath.Join(workDir, "config.yaml")
	if err := os.WriteFile(cfgPath, []byte(cfgBuilder.String()), 0o600); err != nil {
		t.Fatal(err)
	}

	stateDir := filepath.Join(workDir, "state")
	staleCache := filepath.Join(stateDir, "mihomo", "cache.db")
	if err := os.MkdirAll(filepath.Dir(staleCache), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(staleCache, []byte("stale-cache"), 0o600); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Intentionally omit --mihomo-bin and clear PROXY_BRIDGE_MIHOMO_BIN to verify sibling binary discovery.
	cmd := exec.CommandContext(ctx, bin, "run", "--config", cfgPath, "--state-dir", stateDir)
	cmd.Env = filterOutEnv(os.Environ(), "PROXY_BRIDGE_MIHOMO_BIN")
	// https exit proxies use a self-signed certificate: trust it explicitly instead of disabling verification.
	caPEM, err := testkit.LoopbackCertPEM()
	if err != nil {
		t.Fatal(err)
	}
	caPath := filepath.Join(workDir, "test-ca.pem")
	if err := os.WriteFile(caPath, caPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	cmd.Env = append(cmd.Env, mihomo.EnvTrustedCAFile+"="+caPath)
	outBuf := &syncBuffer{}
	cmd.Stdout = outBuf
	cmd.Stderr = outBuf
	if err := cmd.Start(); err != nil {
		t.Fatalf("start proxy-bridge: %v", err)
	}
	waitDone := make(chan error, 1)
	go func() { waitDone <- cmd.Wait() }()

	defer func() {
		cancel()
		select {
		case <-waitDone:
		case <-time.After(5 * time.Second):
		}
	}()

	// Wait until proxy-bridge logs ready and all slot ports accept TCP connections on 127.0.0.1
	waitReadyLog(t, waitDone, outBuf)
	slotNames := make([]string, 0, len(slots))
	for _, s := range slots {
		waitPortReady(t, fmt.Sprintf("127.0.0.1:%d", s.port), waitDone, outBuf)
		slotNames = append(slotNames, s.name)
	}
	waitSlotsUnlocked(t, stateDir, slotNames, outBuf)

	// Verify stale cache.db was deleted before start
	if cacheData, err := os.ReadFile(staleCache); err == nil && string(cacheData) == "stale-cache" {
		t.Fatalf("stale cache.db was not removed before Mihomo startup")
	}

	// Verify HTTP and SOCKS5 client protocols for every slot + counter increments
	for i, s := range slots {
		slotAddr := fmt.Sprintf("127.0.0.1:%d", s.port)
		bridgeBefore := bridge.ConnectCount.Load()
		egReqsBefore, egAuthBefore := s.verifyCounter()
		otherHTTPBefore := egHTTPNoAuth.RequestCount.Load()
		targetBefore := targetHits.Load()

		// A. HTTP client protocol (no local auth)
		httpProxyURL, _ := url.Parse("http://" + slotAddr)
		client := &http.Client{
			Transport: &http.Transport{Proxy: http.ProxyURL(httpProxyURL)},
			Timeout:   10 * time.Second,
		}
		resp, err := client.Get(targetSrv.URL + "/http/" + s.name)
		if err != nil {
			t.Fatalf("slot %s HTTP request failed: %v\nlogs:\n%s", s.name, err, outBuf.String())
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK || string(body) != "TARGET_OK:/http/"+s.name {
			t.Fatalf("slot %s HTTP unexpected response: status=%d body=%q", s.name, resp.StatusCode, string(body))
		}

		// B. SOCKS5 client protocol (no local auth)
		s5Conn, err := testkit.DialThroughSOCKS5(slotAddr, targetHost, targetPort)
		if err != nil {
			t.Fatalf("slot %s SOCKS5 dial failed: %v\nlogs:\n%s", s.name, err, outBuf.String())
		}
		reqStr := fmt.Sprintf("GET /socks5/%s HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", s.name, targetURL.Host)
		if _, err := io.WriteString(s5Conn, reqStr); err != nil {
			_ = s5Conn.Close()
			t.Fatalf("slot %s SOCKS5 write failed: %v", s.name, err)
		}
		s5Resp, err := http.ReadResponse(bufio.NewReader(s5Conn), nil)
		if err != nil {
			_ = s5Conn.Close()
			t.Fatalf("slot %s SOCKS5 read response failed: %v", s.name, err)
		}
		s5Body, _ := io.ReadAll(s5Resp.Body)
		_ = s5Resp.Body.Close()
		_ = s5Conn.Close()
		if s5Resp.StatusCode != http.StatusOK || string(s5Body) != "TARGET_OK:/socks5/"+s.name {
			t.Fatalf("slot %s SOCKS5 unexpected response: status=%d body=%q", s.name, s5Resp.StatusCode, string(s5Body))
		}

		// C. Verify traffic path: client -> slot -> bridge -> exit -> target
		if bridge.ConnectCount.Load() < bridgeBefore+2 {
			t.Fatalf("slot %s did not route both protocols through bridge (before=%d after=%d)",
				s.name, bridgeBefore, bridge.ConnectCount.Load())
		}
		egReqsAfter, egAuthAfter := s.verifyCounter()
		if egReqsAfter < egReqsBefore+2 {
			t.Fatalf("slot %s did not route both protocols through its exit (before=%d after=%d)",
				s.name, egReqsBefore, egReqsAfter)
		}
		if s.expectAuth && egAuthAfter < egAuthBefore+2 {
			t.Fatalf("slot %s exit did not authenticate both requests (before=%d after=%d)",
				s.name, egAuthBefore, egAuthAfter)
		}
		if i != 5 && egHTTPNoAuth.RequestCount.Load() != otherHTTPBefore {
			t.Fatalf("slot %s leaked traffic to unrelated exit egHTTPNoAuth", s.name)
		}
		if targetHits.Load() < targetBefore+2 {
			t.Fatalf("slot %s did not reach target twice", s.name)
		}

		// D. Verify strict 127.0.0.1 loopback binding
		if runtime.GOOS == "linux" {
			c, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.2:%d", s.port), 300*time.Millisecond)
			if err == nil {
				_ = c.Close()
				t.Fatalf("slot %s accepted connection on 127.0.0.2 (expected strict 127.0.0.1 bind)", s.name)
			}
		}
	}

	// Verify generated mihomo.yaml binds strictly to 127.0.0.1
	mihomoYAMLBytes, err := os.ReadFile(filepath.Join(stateDir, "mihomo", "mihomo.yaml"))
	if err != nil {
		t.Fatalf("read generated mihomo.yaml: %v", err)
	}
	mihomoYAML := string(mihomoYAMLBytes)
	if !strings.Contains(mihomoYAML, "allow-lan: false") || !strings.Contains(mihomoYAML, "mixed-port: 0") || strings.Contains(mihomoYAML, "0.0.0.0") {
		t.Fatalf("mihomo.yaml did not enforce strict loopback binding:\n%s", mihomoYAML)
	}

	// Verify logs contain neither exit passwords nor subscription URL
	logs := outBuf.String()
	for _, secret := range []string{"s5p", "hsp", "bridgep", "sub-secret"} {
		if strings.Contains(logs, secret) {
			t.Fatalf("stdout/stderr leaked secret %q:\n%s", secret, logs)
		}
	}

	// Verify graceful shutdown on SIGINT (Unix)
	if runtime.GOOS != "windows" {
		if err := cmd.Process.Signal(os.Interrupt); err != nil {
			t.Fatalf("send SIGINT: %v", err)
		}
		select {
		case err := <-waitDone:
			if err != nil {
				t.Fatalf("expected clean exit on SIGINT, got: %v\nlogs:\n%s", err, outBuf.String())
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("proxy-bridge did not shut down cleanly on SIGINT")
		}
	}
}

func TestRunRejectsBase64SubscriptionWithoutLeakingURL(t *testing.T) {
	bin := buildProxyBridgeBinary(t, "")
	mihomoBin := findMihomoBinary(t)

	b64 := base64.StdEncoding.EncodeToString([]byte("ss://YWVzLTEyOC1nY206cGFzcw@1.2.3.4:8388#node1"))
	subSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(b64))
	}))
	defer subSrv.Close()

	workDir := t.TempDir()
	cfgPath := filepath.Join(workDir, "config.yaml")
	cfgYAML := fmt.Sprintf(`
subscription:
  url: %q
bridges:
  - "b1"
slots:
  - name: "slot-1"
    port: 21099
    exit_proxy: "socks5://127.0.0.1:31099"
    country: "US"
`, subSrv.URL+"/top-secret-subscription-path")
	if err := os.WriteFile(cfgPath, []byte(cfgYAML), 0o600); err != nil {
		t.Fatal(err)
	}

	out, err := exec.Command(bin, "run", "--config", cfgPath, "--state-dir", filepath.Join(workDir, "state"), "--mihomo-bin", mihomoBin).CombinedOutput()
	if err == nil {
		t.Fatalf("expected run to fail on Base64 subscription")
	}
	if strings.Contains(string(out), "top-secret-subscription-path") {
		t.Fatalf("run error leaked subscription URL: %s", string(out))
	}
}

func TestRunReportsMihomoChildCrash(t *testing.T) {
	bin := buildProxyBridgeBinary(t, "")

	// Build a cross-platform helper executable that passes `-t` config check and crashes on run.
	crashSrcDir := t.TempDir()
	crashSrc := filepath.Join(crashSrcDir, "main.go")
	crashCode := `package main
import (
	"fmt"
	"os"
)
func main() {
	for _, a := range os.Args[1:] {
		if a == "-t" {
			fmt.Println("test ok")
			os.Exit(0)
		}
	}
	fmt.Fprintln(os.Stderr, "simulated mihomo crash")
	os.Exit(42)
}
`
	if err := os.WriteFile(crashSrc, []byte(crashCode), 0o600); err != nil {
		t.Fatal(err)
	}
	crashBin := filepath.Join(crashSrcDir, "proxy-bridge-mihomo")
	if runtime.GOOS == "windows" {
		crashBin += ".exe"
	}
	if out, err := exec.Command("go", "build", "-o", crashBin, crashSrc).CombinedOutput(); err != nil {
		t.Fatalf("build crash helper: %v\n%s", err, string(out))
	}

	subSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("proxies:\n  - name: b1\n    type: socks5\n    server: 127.0.0.1\n    port: 1080\n"))
	}))
	defer subSrv.Close()

	ports := reserveFreeLoopbackPorts(t, 1)
	workDir := t.TempDir()
	cfgPath := filepath.Join(workDir, "config.yaml")
	cfgYAML := fmt.Sprintf(`
subscription:
  url: %q
bridges:
  - "b1"
slots:
  - name: "slot-1"
    port: %d
    exit_proxy: "socks5://127.0.0.1:31080"
    country: "US"
`, subSrv.URL, ports[0])
	if err := os.WriteFile(cfgPath, []byte(cfgYAML), 0o600); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	out, err := exec.CommandContext(ctx, bin, "run", "--config", cfgPath, "--state-dir", filepath.Join(workDir, "state"), "--mihomo-bin", crashBin).CombinedOutput()
	if err == nil {
		t.Fatalf("expected non-zero exit when child crashes, output:\n%s", string(out))
	}
	if !strings.Contains(string(out), "simulated mihomo crash") && !strings.Contains(string(out), "exited") {
		t.Fatalf("expected child crash report in output, got:\n%s", string(out))
	}
}

func TestBridgeFailoverOrderAndConfigurableBridgeCheck(t *testing.T) {
	// Target HTTP server
	targetSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprintf(w, "OK:%s", r.URL.Path)
	}))
	defer targetSrv.Close()
	targetURL, _ := url.Parse(targetSrv.URL)
	targetHost, targetPortStr, _ := net.SplitHostPort(targetURL.Host)
	targetPort, _ := strconv.Atoi(targetPortStr)

	// Configurable bridge_check endpoint observed by Mihomo
	var healthHits atomic.Int64
	healthSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/custom-bridge-health" {
			healthHits.Add(1)
			w.WriteHeader(http.StatusNoContent)
			return
		}
		http.NotFound(w, r)
	}))
	defer healthSrv.Close()

	// Three bridges: bridge3, bridge2, bridge1 in subscription (reverse of config order)
	bridge1, err := testkit.StartSOCKS5Proxy("b1u", "b1p")
	if err != nil {
		t.Fatal(err)
	}
	defer bridge1.Close()

	bridge2, err := testkit.StartSOCKS5Proxy("b2u", "b2p")
	if err != nil {
		t.Fatal(err)
	}
	defer bridge2.Close()

	bridge3, err := testkit.StartSOCKS5Proxy("b3u", "b3p")
	if err != nil {
		t.Fatal(err)
	}
	defer bridge3.Close()

	// Two independent exit proxies for two slots
	eg1, err := testkit.StartSOCKS5Proxy("e1u", "e1p")
	if err != nil {
		t.Fatal(err)
	}
	defer eg1.Close()

	tracker := testkit.NewExitTracker()
	eg2, err := testkit.StartHTTPProxy("e2u", "e2p", false)
	if err != nil {
		t.Fatal(err)
	}
	eg2.Label = "eg2"
	eg2.Tracker = tracker
	defer eg2.Close()

	geo1 := testkit.StartGeoServerWithTracker(testkit.GeoRule{IP: "203.0.113.1", Country: "US"}, tracker)
	geo1.SetForLabel("eg2", testkit.GeoRule{IP: "198.51.100.2", Country: "DE"})
	defer geo1.Close()
	geo2 := testkit.StartGeoServerWithTracker(testkit.GeoRule{IP: "203.0.113.1", Country: "US"}, tracker)
	geo2.SetForLabel("eg2", testkit.GeoRule{IP: "198.51.100.2", Country: "DE"})
	defer geo2.Close()

	b1H, b1P := bridge1.HostPort()
	b2H, b2P := bridge2.HostPort()
	b3H, b3P := bridge3.HostPort()

	// Subscription intentionally lists bridge3, bridge2, bridge1; config picks [bridge1, bridge2].
	subYAML := fmt.Sprintf(`
proxies:
  - name: "bridge3"
    type: socks5
    server: %s
    port: %d
    username: b3u
    password: b3p
    udp: true
  - name: "bridge2"
    type: socks5
    server: %s
    port: %d
    username: b2u
    password: b2p
    udp: true
  - name: "bridge1"
    type: socks5
    server: %s
    port: %d
    username: b1u
    password: b1p
    udp: true
`, b3H, b3P, b2H, b2P, b1H, b1P)

	subSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(subYAML))
	}))
	defer subSrv.Close()

	slotPorts := reserveFreeLoopbackPorts(t, 2)
	cfgYAML := fmt.Sprintf(`
subscription:
  url: %q
bridges:
  - "bridge1"
  - "bridge2"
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
  - name: "slot-2"
    port: %d
    exit_proxy: %q
    country: "DE"
`, subSrv.URL+"/sub", healthSrv.URL+"/custom-bridge-health",
		geo1.URL()+"/g1", geo2.URL()+"/g2",
		slotPorts[0], fmt.Sprintf("socks5://e1u:e1p@%s", eg1.Addr()),
		slotPorts[1], fmt.Sprintf("http://e2u:e2p@%s", eg2.Addr()))

	stateDir, logs := startProxyBridgeWithState(t, cfgYAML, slotPorts)
	waitSlotsUnlocked(t, stateDir, []string{"slot-1", "slot-2"}, logs)

	// Verify Mihomo hits custom bridge_check.url
	waitCondition(t, 5*time.Second, func() bool {
		return healthHits.Load() > 0
	}, fmt.Sprintf("expected Mihomo to query custom bridge_check.url; logs:\n%s", logs.String()))

	slot1Addr := fmt.Sprintf("127.0.0.1:%d", slotPorts[0])
	slot2Addr := fmt.Sprintf("127.0.0.1:%d", slotPorts[1])

	// Both slots initially route through bridge1 (first in config.yaml, NOT subscription order)
	b1Before := bridge1.ConnectCount.Load()
	b2Before := bridge2.ConnectCount.Load()
	if body, code, err := httpGetViaSlot(slot1Addr, targetSrv.URL+"/s1-init"); err != nil || code != http.StatusOK || body != "OK:/s1-init" {
		t.Fatalf("slot-1 initial HTTP failed: code=%d body=%q err=%v logs:\n%s", code, body, err, logs.String())
	}
	if body, code, err := httpGetViaSlot(slot2Addr, targetSrv.URL+"/s2-init"); err != nil || code != http.StatusOK || body != "OK:/s2-init" {
		t.Fatalf("slot-2 initial HTTP failed: code=%d body=%q err=%v logs:\n%s", code, body, err, logs.String())
	}
	if bridge1.ConnectCount.Load() < b1Before+2 {
		t.Fatalf("expected both slots to route through bridge1; b1 before=%d after=%d", b1Before, bridge1.ConnectCount.Load())
	}
	if bridge2.ConnectCount.Load() != b2Before {
		t.Fatalf("expected bridge2 unused while bridge1 is up; b2 before=%d after=%d", b2Before, bridge2.ConnectCount.Load())
	}
	if bridge3.ConnectCount.Load() != 0 {
		t.Fatalf("expected unconfigured bridge3 unused, got %d", bridge3.ConnectCount.Load())
	}

	// Stop bridge1 -> Mihomo must automatically fail over both slots to bridge2
	_ = bridge1.Close()

	waitCondition(t, 8*time.Second, func() bool {
		_, code1, err1 := httpGetViaSlot(slot1Addr, targetSrv.URL+"/s1-failover")
		_, code2, err2 := httpGetViaSlot(slot2Addr, targetSrv.URL+"/s2-failover")
		return err1 == nil && code1 == http.StatusOK && err2 == nil && code2 == http.StatusOK
	}, fmt.Sprintf("expected both slots to fail over to bridge2; logs:\n%s", logs.String()))

	// Verify SOCKS5 client protocol on both slots also uses bridge2 and respective exites
	b2Mid := bridge2.ConnectCount.Load()
	eg1Mid := eg1.ConnectCount.Load()
	eg2Mid := eg2.RequestCount.Load()

	if body, code, err := socks5GetViaSlot(slot1Addr, targetHost, targetPort, targetURL.Host, "/s1-s5"); err != nil || code != http.StatusOK || body != "OK:/s1-s5" {
		t.Fatalf("slot-1 SOCKS5 after failover failed: code=%d body=%q err=%v", code, body, err)
	}
	if body, code, err := socks5GetViaSlot(slot2Addr, targetHost, targetPort, targetURL.Host, "/s2-s5"); err != nil || code != http.StatusOK || body != "OK:/s2-s5" {
		t.Fatalf("slot-2 SOCKS5 after failover failed: code=%d body=%q err=%v", code, body, err)
	}
	if bridge2.ConnectCount.Load() < b2Mid+2 {
		t.Fatalf("expected both slots to route through bridge2 after failover (before=%d after=%d)", b2Mid, bridge2.ConnectCount.Load())
	}
	if eg1.ConnectCount.Load() <= eg1Mid || eg2.RequestCount.Load() <= eg2Mid {
		t.Fatalf("expected each slot to route through its own exit (eg1 %d->%d, eg2 %d->%d)",
			eg1Mid, eg1.ConnectCount.Load(), eg2Mid, eg2.RequestCount.Load())
	}
	if bridge3.ConnectCount.Load() != 0 {
		t.Fatalf("expected unconfigured bridge3 unused after failover, got %d", bridge3.ConnectCount.Load())
	}
}

func TestAllBridgesDownAndZeroMatchingBridgesRejectWithoutDirectBypass(t *testing.T) {
	t.Run("all bridges stopped", func(t *testing.T) {
		var targetHits atomic.Int64
		targetSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			targetHits.Add(1)
			_, _ = w.Write([]byte("OK"))
		}))
		defer targetSrv.Close()
		targetURL, _ := url.Parse(targetSrv.URL)
		targetHost, targetPortStr, _ := net.SplitHostPort(targetURL.Host)
		targetPort, _ := strconv.Atoi(targetPortStr)

		healthSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusNoContent)
		}))
		defer healthSrv.Close()

		bridge1, err := testkit.StartSOCKS5Proxy("b1u", "b1p")
		if err != nil {
			t.Fatal(err)
		}
		defer bridge1.Close()

		bridge2, err := testkit.StartSOCKS5Proxy("b2u", "b2p")
		if err != nil {
			t.Fatal(err)
		}
		defer bridge2.Close()

		// Exit proxies remain directly reachable on 127.0.0.1 throughout the test.
		eg1, err := testkit.StartSOCKS5Proxy("e1u", "e1p")
		if err != nil {
			t.Fatal(err)
		}
		defer eg1.Close()

		tracker := testkit.NewExitTracker()
		eg2, err := testkit.StartHTTPProxy("e2u", "e2p", false)
		if err != nil {
			t.Fatal(err)
		}
		eg2.Label = "eg2"
		eg2.Tracker = tracker
		defer eg2.Close()

		geo1 := testkit.StartGeoServerWithTracker(testkit.GeoRule{IP: "203.0.113.1", Country: "US"}, tracker)
		geo1.SetForLabel("eg2", testkit.GeoRule{IP: "198.51.100.2", Country: "DE"})
		defer geo1.Close()
		geo2 := testkit.StartGeoServerWithTracker(testkit.GeoRule{IP: "203.0.113.1", Country: "US"}, tracker)
		geo2.SetForLabel("eg2", testkit.GeoRule{IP: "198.51.100.2", Country: "DE"})
		defer geo2.Close()

		b1H, b1P := bridge1.HostPort()
		b2H, b2P := bridge2.HostPort()
		subYAML := fmt.Sprintf(`
proxies:
  - name: "bridge1"
    type: socks5
    server: %s
    port: %d
    username: b1u
    password: b1p
  - name: "bridge2"
    type: socks5
    server: %s
    port: %d
    username: b2u
    password: b2p
`, b1H, b1P, b2H, b2P)
		subSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte(subYAML))
		}))
		defer subSrv.Close()

		slotPorts := reserveFreeLoopbackPorts(t, 2)
		cfgYAML := fmt.Sprintf(`
subscription:
  url: %q
bridges:
  - "bridge1"
  - "bridge2"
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
  - name: "slot-2"
    port: %d
    exit_proxy: %q
    country: "DE"
`, subSrv.URL+"/sub", healthSrv.URL+"/health",
			geo1.URL()+"/g1", geo2.URL()+"/g2",
			slotPorts[0], fmt.Sprintf("socks5://e1u:e1p@%s", eg1.Addr()),
			slotPorts[1], fmt.Sprintf("http://e2u:e2p@%s", eg2.Addr()))

		stateDir, logs := startProxyBridgeWithState(t, cfgYAML, slotPorts)
		waitSlotsUnlocked(t, stateDir, []string{"slot-1", "slot-2"}, logs)
		slot1Addr := fmt.Sprintf("127.0.0.1:%d", slotPorts[0])
		slot2Addr := fmt.Sprintf("127.0.0.1:%d", slotPorts[1])

		if _, code, err := httpGetViaSlot(slot1Addr, targetSrv.URL+"/warm1"); err != nil || code != http.StatusOK {
			t.Fatalf("warmup slot-1 failed: code=%d err=%v logs:\n%s", code, err, logs.String())
		}
		if _, code, err := httpGetViaSlot(slot2Addr, targetSrv.URL+"/warm2"); err != nil || code != http.StatusOK {
			t.Fatalf("warmup slot-2 failed: code=%d err=%v logs:\n%s", code, err, logs.String())
		}

		// Stop ALL bridges while eg1, eg2, and targetSrv stay alive on 127.0.0.1.
		_ = bridge1.Close()
		_ = bridge2.Close()

		// Record counters right after stopping all bridges, then wait past one check interval.
		time.Sleep(1500 * time.Millisecond)
		eg1Before := eg1.ConnectCount.Load()
		eg2Before := eg2.RequestCount.Load()
		targetBefore := targetHits.Load()

		for _, addr := range []string{slot1Addr, slot2Addr} {
			_, code, err := httpGetViaSlot(addr, targetSrv.URL+"/no-bypass")
			if err == nil && code == http.StatusOK {
				t.Fatalf("expected HTTP failure when all bridges are stopped on %s, got 200", addr)
			}
			if err == nil && code != http.StatusBadGateway {
				t.Fatalf("expected 502 or transport error when all bridges are stopped on %s, got %d", addr, code)
			}

			_, s5Code, s5Err := socks5GetViaSlot(addr, targetHost, targetPort, targetURL.Host, "/no-bypass-s5")
			if s5Err == nil && s5Code == http.StatusOK {
				t.Fatalf("expected SOCKS5 failure when all bridges are stopped on %s, got 200", addr)
			}
		}

		if eg1.ConnectCount.Load() != eg1Before || eg2.RequestCount.Load() != eg2Before || targetHits.Load() != targetBefore {
			t.Fatalf("detected direct bypass when all bridges stopped: eg1 %d->%d, eg2 %d->%d, target %d->%d",
				eg1Before, eg1.ConnectCount.Load(),
				eg2Before, eg2.RequestCount.Load(),
				targetBefore, targetHits.Load())
		}
	})

	for _, tc := range []struct {
		name        string
		bridgesYAML string
		expectWarn  bool
	}{
		{name: "zero matching bridges routes to REJECT", bridgesYAML: "bridges:\n  - \"missing-bridge\"", expectWarn: true},
		{name: "empty bridges list routes to REJECT", bridgesYAML: "bridges: []", expectWarn: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var targetHits atomic.Int64
			targetSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				targetHits.Add(1)
				_, _ = w.Write([]byte("OK"))
			}))
			defer targetSrv.Close()
			targetURL, _ := url.Parse(targetSrv.URL)
			targetHost, targetPortStr, _ := net.SplitHostPort(targetURL.Host)
			targetPort, _ := strconv.Atoi(targetPortStr)

			healthSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(http.StatusNoContent)
			}))
			defer healthSrv.Close()

			bridge1, err := testkit.StartSOCKS5Proxy("b1u", "b1p")
			if err != nil {
				t.Fatal(err)
			}
			defer bridge1.Close()

			eg1, err := testkit.StartSOCKS5Proxy("e1u", "e1p")
			if err != nil {
				t.Fatal(err)
			}
			defer eg1.Close()

			b1H, b1P := bridge1.HostPort()
			subYAML := fmt.Sprintf(`
proxies:
  - name: "other-bridge"
    type: socks5
    server: %s
    port: %d
    username: b1u
    password: b1p
`, b1H, b1P)
			subSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_, _ = w.Write([]byte(subYAML))
			}))
			defer subSrv.Close()

			geo1 := testkit.StartGeoServer(testkit.GeoRule{IP: "203.0.113.1", Country: "US"})
			defer geo1.Close()
			geo2 := testkit.StartGeoServer(testkit.GeoRule{IP: "203.0.113.1", Country: "US"})
			defer geo2.Close()

			slotPorts := reserveFreeLoopbackPorts(t, 1)
			cfgYAML := fmt.Sprintf(`
subscription:
  url: %q
%s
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
`, subSrv.URL+"/sub", tc.bridgesYAML, healthSrv.URL+"/health",
				geo1.URL()+"/g1", geo2.URL()+"/g2",
				slotPorts[0], fmt.Sprintf("socks5://e1u:e1p@%s", eg1.Addr()))

			logs := startProxyBridgeForE2E(t, cfgYAML, slotPorts)
			if tc.expectWarn && !strings.Contains(logs.String(), "not found in subscription") {
				t.Fatalf("expected missing bridge warning in logs, got:\n%s", logs.String())
			}

			slotAddr := fmt.Sprintf("127.0.0.1:%d", slotPorts[0])
			_, code, err := httpGetViaSlot(slotAddr, targetSrv.URL+"/zero-bridges")
			if err == nil && code == http.StatusOK {
				t.Fatalf("expected HTTP failure with %s, got 200", tc.name)
			}
			if _, s5Code, s5Err := socks5GetViaSlot(slotAddr, targetHost, targetPort, targetURL.Host, "/zero-bridges-s5"); s5Err == nil && s5Code == http.StatusOK {
				t.Fatalf("expected SOCKS5 failure with %s, got 200", tc.name)
			}

			if bridge1.ConnectCount.Load() != 0 || eg1.ConnectCount.Load() != 0 || targetHits.Load() != 0 {
				t.Fatalf("expected zero connections with %s, got bridge=%d eg1=%d target=%d",
					tc.name, bridge1.ConnectCount.Load(), eg1.ConnectCount.Load(), targetHits.Load())
			}
		})
	}
}

func TestUDPPolicyFullChainAllowedAndUnsupportedRejected(t *testing.T) {
	t.Run("full chain supports UDP", func(t *testing.T) {
		udpTarget, err := testkit.StartUDPEchoServer()
		if err != nil {
			t.Fatal(err)
		}
		defer udpTarget.Close()
		targetHost, targetPort := udpTarget.HostPort()

		healthSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusNoContent)
		}))
		defer healthSrv.Close()

		bridgeUDP, err := testkit.StartSOCKS5ProxyWithUDP("bu", "bp", true)
		if err != nil {
			t.Fatal(err)
		}
		defer bridgeUDP.Close()

		exitUDP, err := testkit.StartSOCKS5ProxyWithUDP("eu", "ep", true)
		if err != nil {
			t.Fatal(err)
		}
		defer exitUDP.Close()

		bH, bP := bridgeUDP.HostPort()
		subYAML := fmt.Sprintf(`
proxies:
  - name: "bridge-udp"
    type: socks5
    server: %s
    port: %d
    username: bu
    password: bp
    udp: true
`, bH, bP)
		subSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte(subYAML))
		}))
		defer subSrv.Close()

		geo1 := testkit.StartGeoServer(testkit.GeoRule{IP: "203.0.113.1", Country: "US"})
		defer geo1.Close()
		geo2 := testkit.StartGeoServer(testkit.GeoRule{IP: "203.0.113.1", Country: "US"})
		defer geo2.Close()

		slotPorts := reserveFreeLoopbackPorts(t, 1)
		cfgYAML := fmt.Sprintf(`
subscription:
  url: %q
bridges:
  - "bridge-udp"
bridge_check:
  url: %q
  interval: "1s"
country_check:
  interval: "5m"
  services:
    - %q
    - %q
slots:
  - name: "slot-udp"
    port: %d
    exit_proxy: %q
    country: "US"
`, subSrv.URL+"/sub", healthSrv.URL+"/health",
			geo1.URL()+"/g1", geo2.URL()+"/g2",
			slotPorts[0], fmt.Sprintf("socks5://eu:ep@%s", exitUDP.Addr()))

		stateDir, logs := startProxyBridgeWithState(t, cfgYAML, slotPorts)
		waitSlotsUnlocked(t, stateDir, []string{"slot-udp"}, logs)
		slotAddr := fmt.Sprintf("127.0.0.1:%d", slotPorts[0])

		got, err := testkit.UDPEchoThroughSOCKS5(slotAddr, targetHost, targetPort, []byte("hello-udp-ok"), 3*time.Second)
		if err != nil {
			t.Fatalf("UDP echo through full UDP chain failed: %v\nlogs:\n%s", err, logs.String())
		}
		if string(got) != "ECHO:hello-udp-ok" {
			t.Fatalf("UDP echo mismatch: got %q, want %q", string(got), "ECHO:hello-udp-ok")
		}
		if bridgeUDP.UDPCount.Load() < 1 || exitUDP.UDPCount.Load() < 1 || udpTarget.PacketCount.Load() != 1 {
			t.Fatalf("expected UDP to traverse full chain (bridge->exit->target), got bridge=%d exit=%d target=%d",
				bridgeUDP.UDPCount.Load(), exitUDP.UDPCount.Load(), udpTarget.PacketCount.Load())
		}
	})

	t.Run("HTTP exit rejects UDP without direct bypass", func(t *testing.T) {
		udpTarget, err := testkit.StartUDPEchoServer()
		if err != nil {
			t.Fatal(err)
		}
		defer udpTarget.Close()
		targetHost, targetPort := udpTarget.HostPort()

		healthSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusNoContent)
		}))
		defer healthSrv.Close()

		bridgeUDP, err := testkit.StartSOCKS5ProxyWithUDP("bu", "bp", true)
		if err != nil {
			t.Fatal(err)
		}
		defer bridgeUDP.Close()

		exitHTTP, err := testkit.StartHTTPProxy("hu", "hp", false)
		if err != nil {
			t.Fatal(err)
		}
		defer exitHTTP.Close()

		bH, bP := bridgeUDP.HostPort()
		subYAML := fmt.Sprintf(`
proxies:
  - name: "bridge-udp"
    type: socks5
    server: %s
    port: %d
    username: bu
    password: bp
    udp: true
`, bH, bP)
		subSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte(subYAML))
		}))
		defer subSrv.Close()

		geo1 := testkit.StartGeoServer(testkit.GeoRule{IP: "203.0.113.1", Country: "US"})
		defer geo1.Close()
		geo2 := testkit.StartGeoServer(testkit.GeoRule{IP: "203.0.113.1", Country: "US"})
		defer geo2.Close()

		slotPorts := reserveFreeLoopbackPorts(t, 1)
		cfgYAML := fmt.Sprintf(`
subscription:
  url: %q
bridges:
  - "bridge-udp"
bridge_check:
  url: %q
  interval: "1s"
country_check:
  interval: "5m"
  services:
    - %q
    - %q
slots:
  - name: "slot-http-exit"
    port: %d
    exit_proxy: %q
    country: "US"
`, subSrv.URL+"/sub", healthSrv.URL+"/health",
			geo1.URL()+"/g1", geo2.URL()+"/g2",
			slotPorts[0], fmt.Sprintf("http://hu:hp@%s", exitHTTP.Addr()))

		stateDir, logs := startProxyBridgeWithState(t, cfgYAML, slotPorts)
		waitSlotsUnlocked(t, stateDir, []string{"slot-http-exit"}, logs)
		slotAddr := fmt.Sprintf("127.0.0.1:%d", slotPorts[0])

		if resp, err := testkit.UDPEchoThroughSOCKS5(slotAddr, targetHost, targetPort, []byte("no-udp-http"), 800*time.Millisecond); err == nil {
			t.Fatalf("expected UDP to be rejected for HTTP exit, got %q", string(resp))
		}
		if udpTarget.PacketCount.Load() != 0 || bridgeUDP.UDPCount.Load() != 0 {
			t.Fatalf("expected zero UDP packets when HTTP exit lacks UDP support, got target=%d bridge=%d",
				udpTarget.PacketCount.Load(), bridgeUDP.UDPCount.Load())
		}
	})

	t.Run("bridge without UDP rejects UDP without direct bypass", func(t *testing.T) {
		for _, subUDPFlag := range []bool{false, true} {
			name := fmt.Sprintf("sub_udp_%v", subUDPFlag)
			t.Run(name, func(t *testing.T) {
				udpTarget, err := testkit.StartUDPEchoServer()
				if err != nil {
					t.Fatal(err)
				}
				defer udpTarget.Close()
				targetHost, targetPort := udpTarget.HostPort()

				healthSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					w.WriteHeader(http.StatusNoContent)
				}))
				defer healthSrv.Close()

				// Bridge server denies UDP ASSOCIATE.
				bridgeNoUDP, err := testkit.StartSOCKS5ProxyWithUDP("bu", "bp", false)
				if err != nil {
					t.Fatal(err)
				}
				defer bridgeNoUDP.Close()

				exitUDP, err := testkit.StartSOCKS5ProxyWithUDP("eu", "ep", true)
				if err != nil {
					t.Fatal(err)
				}
				defer exitUDP.Close()

				bH, bP := bridgeNoUDP.HostPort()
				subYAML := fmt.Sprintf(`
proxies:
  - name: "bridge-noudp"
    type: socks5
    server: %s
    port: %d
    username: bu
    password: bp
    udp: %v
`, bH, bP, subUDPFlag)
				subSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					_, _ = w.Write([]byte(subYAML))
				}))
				defer subSrv.Close()

				geo1 := testkit.StartGeoServer(testkit.GeoRule{IP: "203.0.113.1", Country: "US"})
				defer geo1.Close()
				geo2 := testkit.StartGeoServer(testkit.GeoRule{IP: "203.0.113.1", Country: "US"})
				defer geo2.Close()

				slotPorts := reserveFreeLoopbackPorts(t, 1)
				cfgYAML := fmt.Sprintf(`
subscription:
  url: %q
bridges:
  - "bridge-noudp"
bridge_check:
  url: %q
  interval: "1s"
country_check:
  interval: "5m"
  services:
    - %q
    - %q
slots:
  - name: "slot-noudp-bridge"
    port: %d
    exit_proxy: %q
    country: "US"
`, subSrv.URL+"/sub", healthSrv.URL+"/health",
					geo1.URL()+"/g1", geo2.URL()+"/g2",
					slotPorts[0], fmt.Sprintf("socks5://eu:ep@%s", exitUDP.Addr()))

				stateDir, logs := startProxyBridgeWithState(t, cfgYAML, slotPorts)
				waitSlotsUnlocked(t, stateDir, []string{"slot-noudp-bridge"}, logs)
				slotAddr := fmt.Sprintf("127.0.0.1:%d", slotPorts[0])

				if resp, err := testkit.UDPEchoThroughSOCKS5(slotAddr, targetHost, targetPort, []byte("no-udp-bridge"), 800*time.Millisecond); err == nil {
					t.Fatalf("expected UDP to be rejected when bridge lacks UDP support, got %q", string(resp))
				}
				if udpTarget.PacketCount.Load() != 0 || exitUDP.UDPCount.Load() != 0 || bridgeNoUDP.UDPCount.Load() != 0 {
					t.Fatalf("expected zero UDP packets when bridge lacks UDP support, got target=%d exit=%d bridge=%d",
						udpTarget.PacketCount.Load(), exitUDP.UDPCount.Load(), bridgeNoUDP.UDPCount.Load())
				}
			})
		}
	})
}

func startProxyBridgeForE2E(t *testing.T, cfgYAML string, slotPorts []int) *syncBuffer {
	t.Helper()
	_, logs := startProxyBridgeWithState(t, cfgYAML, slotPorts)
	return logs
}

func waitSlotsUnlocked(t *testing.T, stateDir string, slots []string, logs *syncBuffer) {
	t.Helper()
	waitCondition(t, 10*time.Second, func() bool {
		events := readLogEvents(t, stateDir)
		unlocked := make(map[string]bool, len(slots))
		for _, ev := range events {
			if ev.Event == "slot_unlocked" {
				unlocked[ev.Slot] = true
			}
		}
		for _, s := range slots {
			if !unlocked[s] {
				return false
			}
		}
		return true
	}, fmt.Sprintf("timed out waiting for slots %v to unlock; logs:\n%s", slots, logs.String()))
}

func httpGetViaSlot(slotAddr, targetURL string) (string, int, error) {
	proxyURL, err := url.Parse("http://" + slotAddr)
	if err != nil {
		return "", 0, err
	}
	client := &http.Client{
		Transport: &http.Transport{
			Proxy:             http.ProxyURL(proxyURL),
			DisableKeepAlives: true,
		},
		Timeout: 3 * time.Second,
	}
	resp, err := client.Get(targetURL)
	if err != nil {
		return "", 0, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	return string(body), resp.StatusCode, err
}

func socks5GetViaSlot(slotAddr, targetHost string, targetPort int, hostHeader, path string) (string, int, error) {
	c, err := testkit.DialThroughSOCKS5(slotAddr, targetHost, targetPort)
	if err != nil {
		return "", 0, err
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(3 * time.Second))

	reqStr := fmt.Sprintf("GET %s HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", path, hostHeader)
	if _, err := io.WriteString(c, reqStr); err != nil {
		return "", 0, err
	}
	resp, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil {
		return "", 0, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	return string(body), resp.StatusCode, err
}

func waitCondition(t *testing.T, timeout time.Duration, cond func() bool, failMsg string) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(150 * time.Millisecond)
	}
	t.Fatal(failMsg)
}

func waitReadyLog(t *testing.T, waitDone <-chan error, logs *syncBuffer) {
	t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		select {
		case err := <-waitDone:
			t.Fatalf("proxy-bridge exited prematurely (%v); logs:\n%s", err, logs.String())
		default:
		}
		if strings.Contains(logs.String(), "proxy-bridge ready:") {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for proxy-bridge ready log; logs:\n%s", logs.String())
}

func waitPortReady(t *testing.T, addr string, waitDone <-chan error, logs *syncBuffer) {
	t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		select {
		case err := <-waitDone:
			t.Fatalf("proxy-bridge exited prematurely (%v); logs:\n%s", err, logs.String())
		default:
		}
		c, err := net.DialTimeout("tcp", addr, 200*time.Millisecond)
		if err == nil {
			_ = c.Close()
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s; logs:\n%s", addr, logs.String())
}

func filterOutEnv(env []string, key string) []string {
	prefix := key + "="
	out := make([]string, 0, len(env))
	for _, e := range env {
		if !strings.HasPrefix(e, prefix) {
			out = append(out, e)
		}
	}
	return out
}

type syncBuffer struct {
	mu  sync.Mutex
	buf strings.Builder
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}
