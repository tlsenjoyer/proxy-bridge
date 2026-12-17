package mihomo

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"time"
)

// StartOptions configures launching and supervising proxy-bridge-mihomo.
type StartOptions struct {
	BinaryPath     string
	WorkDir        string
	ConfigYAML     []byte
	ControllerAddr string
	Secret         string
	ListenAddrs    []string
	ReadyTimeout   time.Duration
}

// Process represents a running supervised proxy-bridge-mihomo child process.
type Process struct {
	cmd            *exec.Cmd
	workDir        string
	controllerAddr string
	secret         string
	httpClient     *http.Client

	waitCh chan error
	output *tailBuffer
}

// ReserveController allocates an ephemeral 127.0.0.1:port address and random secret for Mihomo's controller.
func ReserveController() (addr, secret string, err error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return "", "", fmt.Errorf("allocate controller port: %w", err)
	}
	addr = ln.Addr().String()
	_ = ln.Close()

	b := make([]byte, 24)
	if _, err := rand.Read(b); err != nil {
		return "", "", fmt.Errorf("generate controller secret: %w", err)
	}
	return addr, hex.EncodeToString(b), nil
}

// Start writes mihomo.yaml into WorkDir, removes any stale cache.db, validates the
// config with `proxy-bridge-mihomo -t`, starts the child process, and waits for controller readiness.
func Start(ctx context.Context, opts StartOptions) (*Process, error) {
	if opts.ReadyTimeout <= 0 {
		opts.ReadyTimeout = 10 * time.Second
	}
	if opts.ControllerAddr == "" || opts.Secret == "" {
		return nil, errors.New("controller address and secret are required")
	}
	if err := os.MkdirAll(opts.WorkDir, 0o700); err != nil {
		return nil, fmt.Errorf("create mihomo workdir: %w", err)
	}

	cfgPath := filepath.Join(opts.WorkDir, "mihomo.yaml")
	if err := writeFileAtomic(cfgPath, opts.ConfigYAML, 0o600); err != nil {
		return nil, fmt.Errorf("write mihomo.yaml: %w", err)
	}

	if err := removeStaleCacheDB(opts.WorkDir); err != nil {
		return nil, err
	}

	testCmd := exec.CommandContext(ctx, opts.BinaryPath, "-d", opts.WorkDir, "-f", cfgPath, "-t")
	configureChildProc(testCmd)
	if out, err := testCmd.CombinedOutput(); err != nil {
		return nil, fmt.Errorf("mihomo config check failed: %w (%s)", err, bytes.TrimSpace(out))
	}

	if err := removeStaleCacheDB(opts.WorkDir); err != nil {
		return nil, err
	}

	cmd := exec.Command(opts.BinaryPath, "-d", opts.WorkDir, "-f", cfgPath)
	configureChildProc(cmd)
	outBuf := &tailBuffer{max: 8192}
	cmd.Stdout = outBuf
	cmd.Stderr = outBuf

	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("start %s: %w", BinaryName(), err)
	}

	p := &Process{
		cmd:            cmd,
		workDir:        opts.WorkDir,
		controllerAddr: opts.ControllerAddr,
		secret:         opts.Secret,
		httpClient:     &http.Client{Timeout: 2 * time.Second},
		waitCh:         make(chan error, 1),
		output:         outBuf,
	}

	go func() {
		p.waitCh <- cmd.Wait()
		close(p.waitCh)
	}()

	if err := p.waitReady(ctx, opts.ReadyTimeout, opts.ListenAddrs); err != nil {
		_ = p.Stop(3 * time.Second)
		return nil, err
	}

	return p, nil
}

// Done returns a channel that receives the child exit error when proxy-bridge-mihomo terminates.
func (p *Process) Done() <-chan error {
	return p.waitCh
}

// ControllerAddr returns the host:port address for Mihomo's external-controller API.
func (p *Process) ControllerAddr() string {
	return p.controllerAddr
}

// ControllerURL returns the base HTTP URL for Mihomo's external-controller API.
func (p *Process) ControllerURL() string {
	return "http://" + p.controllerAddr
}

// Secret returns the bearer token configured for Mihomo's external-controller API.
func (p *Process) Secret() string {
	return p.secret
}

// Output returns recent child stdout/stderr output for diagnostics.
func (p *Process) Output() string {
	return p.output.String()
}

// PID returns the OS process ID of the running Mihomo child process, or 0 if unavailable.
func (p *Process) PID() int {
	if p == nil || p.cmd == nil || p.cmd.Process == nil {
		return 0
	}
	return p.cmd.Process.Pid
}

// Stop gracefully terminates proxy-bridge-mihomo and force-kills it after timeout.
func (p *Process) Stop(timeout time.Duration) error {
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	_ = terminateChildProcess(p.cmd)

	select {
	case err, ok := <-p.waitCh:
		if !ok {
			return nil
		}
		return err
	case <-time.After(timeout):
		if p.cmd.Process != nil {
			_ = p.cmd.Process.Kill()
		}
		err, ok := <-p.waitCh
		if !ok {
			return nil
		}
		return err
	}
}

func (p *Process) waitReady(ctx context.Context, timeout time.Duration, listenAddrs []string) error {
	deadline := time.Now().Add(timeout)

	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case err, ok := <-p.waitCh:
			if !ok {
				return fmt.Errorf("%s exited during startup: %s", BinaryName(), p.output.String())
			}
			return fmt.Errorf("%s exited during startup (%v): %s", BinaryName(), err, p.output.String())
		default:
		}

		if p.controllerAndListenersReady(ctx, listenAddrs) {
			// Mihomo's listener sockets can accept connections briefly before internal tunnel/provider wiring settles.
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(100 * time.Millisecond):
			}
			return nil
		}

		if time.Now().After(deadline) {
			return fmt.Errorf("timed out waiting for %s controller readiness: %s", BinaryName(), p.output.String())
		}
		time.Sleep(25 * time.Millisecond)
	}
}

func (p *Process) controllerAndListenersReady(ctx context.Context, listenAddrs []string) bool {
	if !p.getOK(ctx, "/version", nil) {
		return false
	}
	var proxiesResp struct {
		Proxies map[string]any `json:"proxies"`
	}
	if !p.getOK(ctx, "/proxies", &proxiesResp) || len(proxiesResp.Proxies) == 0 {
		return false
	}
	var rulesResp struct {
		Rules []any `json:"rules"`
	}
	if !p.getOK(ctx, "/rules", &rulesResp) || len(rulesResp.Rules) == 0 {
		return false
	}
	for _, addr := range listenAddrs {
		c, err := net.DialTimeout("tcp", addr, 150*time.Millisecond)
		if err != nil {
			return false
		}
		_ = c.Close()
	}
	return true
}

func (p *Process) getOK(ctx context.Context, path string, dst any) bool {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, p.ControllerURL()+path, nil)
	if err != nil {
		return false
	}
	req.Header.Set("Authorization", "Bearer "+p.secret)
	resp, err := p.httpClient.Do(req)
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return false
	}
	if dst != nil {
		if err := json.NewDecoder(resp.Body).Decode(dst); err != nil {
			return false
		}
	}
	return true
}

func removeStaleCacheDB(workDir string) error {
	cachePath := filepath.Join(workDir, "cache.db")
	if err := os.Remove(cachePath); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("remove stale cache.db: %w", err)
	}
	return nil
}

func writeFileAtomic(path string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".mihomo-cfg-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		_ = tmp.Close()
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()

	if _, err := tmp.Write(data); err != nil {
		return err
	}
	if err := tmp.Chmod(mode); err != nil {
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	cleanup = false
	return nil
}

type tailBuffer struct {
	mu  sync.Mutex
	max int
	buf bytes.Buffer
}

func (t *tailBuffer) Write(p []byte) (int, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	_, _ = t.buf.Write(p)
	if t.buf.Len() > t.max {
		excess := t.buf.Len() - t.max
		t.buf.Next(excess)
	}
	return len(p), nil
}

func (t *tailBuffer) String() string {
	t.mu.Lock()
	defer t.mu.Unlock()
	return string(bytes.TrimSpace(t.buf.Bytes()))
}
