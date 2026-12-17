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
    egress: "socks5://user:pass@127.0.0.1:31001"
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
    egress: "baduser:badsecret999@127.0.0.1:31001"
    country: "US"
`
	if err := os.WriteFile(badPath, []byte(badCfg), 0o600); err != nil {
		t.Fatal(err)
	}

	out, err = exec.Command(bin, "check", "--config", badPath).CombinedOutput()
	if err == nil {
		t.Fatalf("expected check to fail on schemeless egress, output:\n%s", string(out))
	}
	if strings.Contains(string(out), "badsecret999") || strings.Contains(string(out), "very-secret-sub-url") {
		t.Fatalf("check error leaked secret: %s", string(out))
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

	// 3. Local egress proxies (SOCKS5/HTTP/HTTPS, with and without auth)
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

	// 5. Config covering all 3 schemes (socks5, http, https) and all 3 forms
	slotPorts := reserveFreeLoopbackPorts(t, 9)
	type slotSpec struct {
		name           string
		port           int
		egress         string
		skipCertVerify bool
		verifyCounter  func() (reqs int64, auth int64)
		expectAuth     bool
	}
	slots := []slotSpec{
		{
			name:   "s1-socks5-userat",
			port:   slotPorts[0],
			egress: fmt.Sprintf("socks5://s5u:s5p@%s", egSocksAuth.Addr()),
			verifyCounter: func() (int64, int64) {
				return egSocksAuth.ConnectCount.Load(), egSocksAuth.AuthCount.Load()
			},
			expectAuth: true,
		},
		{
			name:   "s2-socks5-hostauth",
			port:   slotPorts[1],
			egress: fmt.Sprintf("socks5://%s:s5u:s5p", egSocksAuth.Addr()),
			verifyCounter: func() (int64, int64) {
				return egSocksAuth.ConnectCount.Load(), egSocksAuth.AuthCount.Load()
			},
			expectAuth: true,
		},
		{
			name:   "s3-socks5-noauth",
			port:   slotPorts[2],
			egress: fmt.Sprintf("socks5://%s", egSocksNoAuth.Addr()),
			verifyCounter: func() (int64, int64) {
				return egSocksNoAuth.ConnectCount.Load(), 0
			},
		},
		{
			name:   "s4-http-userat",
			port:   slotPorts[3],
			egress: fmt.Sprintf("http://hu:hp@%s", egHTTPAuth.Addr()),
			verifyCounter: func() (int64, int64) {
				return egHTTPAuth.RequestCount.Load(), egHTTPAuth.AuthCount.Load()
			},
			expectAuth: true,
		},
		{
			name:   "s5-http-hostauth",
			port:   slotPorts[4],
			egress: fmt.Sprintf("http://%s:hu:hp", egHTTPAuth.Addr()),
			verifyCounter: func() (int64, int64) {
				return egHTTPAuth.RequestCount.Load(), egHTTPAuth.AuthCount.Load()
			},
			expectAuth: true,
		},
		{
			name:   "s6-http-noauth",
			port:   slotPorts[5],
			egress: fmt.Sprintf("http://%s", egHTTPNoAuth.Addr()),
			verifyCounter: func() (int64, int64) {
				return egHTTPNoAuth.RequestCount.Load(), 0
			},
		},
		{
			name:           "s7-https-userat",
			port:           slotPorts[6],
			egress:         fmt.Sprintf("https://hsu:hsp@%s", egHTTPSAuth.Addr()),
			skipCertVerify: true,
			verifyCounter: func() (int64, int64) {
				return egHTTPSAuth.RequestCount.Load(), egHTTPSAuth.AuthCount.Load()
			},
			expectAuth: true,
		},
		{
			name:           "s8-https-hostauth",
			port:           slotPorts[7],
			egress:         fmt.Sprintf("https://%s:hsu:hsp", egHTTPSAuth.Addr()),
			skipCertVerify: true,
			verifyCounter: func() (int64, int64) {
				return egHTTPSAuth.RequestCount.Load(), egHTTPSAuth.AuthCount.Load()
			},
			expectAuth: true,
		},
		{
			name:           "s9-https-noauth",
			port:           slotPorts[8],
			egress:         fmt.Sprintf("https://%s", egHTTPSNoAuth.Addr()),
			skipCertVerify: true,
			verifyCounter: func() (int64, int64) {
				return egHTTPSNoAuth.RequestCount.Load(), 0
			},
		},
	}

	var cfgBuilder strings.Builder
	cfgBuilder.WriteString(fmt.Sprintf("subscription:\n  url: %q\nbridges:\n  - \"bridge-main\"\nslots:\n", subSrv.URL+"/sub-secret"))
	for _, s := range slots {
		cfgBuilder.WriteString(fmt.Sprintf("  - name: %q\n    port: %d\n    egress: %q\n    country: \"US\"\n", s.name, s.port, s.egress))
		if s.skipCertVerify {
			cfgBuilder.WriteString("    skip_cert_verify: true\n")
		}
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

	// Wait until slot 0 accepts TCP connections on 127.0.0.1
	waitPortReady(t, fmt.Sprintf("127.0.0.1:%d", slots[0].port), waitDone, outBuf)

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

		// C. Verify traffic path: client -> slot -> bridge -> egress -> target
		if bridge.ConnectCount.Load() < bridgeBefore+2 {
			t.Fatalf("slot %s did not route both protocols through bridge (before=%d after=%d)",
				s.name, bridgeBefore, bridge.ConnectCount.Load())
		}
		egReqsAfter, egAuthAfter := s.verifyCounter()
		if egReqsAfter < egReqsBefore+2 {
			t.Fatalf("slot %s did not route both protocols through its egress (before=%d after=%d)",
				s.name, egReqsBefore, egReqsAfter)
		}
		if s.expectAuth && egAuthAfter < egAuthBefore+2 {
			t.Fatalf("slot %s egress did not authenticate both requests (before=%d after=%d)",
				s.name, egAuthBefore, egAuthAfter)
		}
		if i != 5 && egHTTPNoAuth.RequestCount.Load() != otherHTTPBefore {
			t.Fatalf("slot %s leaked traffic to unrelated egress egHTTPNoAuth", s.name)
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

	// Verify logs contain neither egress passwords nor subscription URL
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
    egress: "socks5://127.0.0.1:31099"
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
    egress: "socks5://127.0.0.1:31080"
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
