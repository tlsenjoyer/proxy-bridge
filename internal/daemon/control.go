package daemon

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/tlsenjoyer/proxy-bridge/internal/fssec"
)

const controlFileName = "control.json"

// ControlInfo stores the local loopback IPC endpoint and bearer token for CLI control commands.
type ControlInfo struct {
	Addr  string `json:"addr"`
	Token string `json:"token"`
	PID   int    `json:"pid"`
}

// SubscriptionUpdateResult summarizes the outcome of a manual or periodic subscription refresh.
type SubscriptionUpdateResult struct {
	Status         string   `json:"status"`
	Bridges        int      `json:"bridges"`
	MissingBridges []string `json:"missing_bridges,omitempty"`
	Warnings       []string `json:"warnings,omitempty"`
}

func controlFilePath(stateDir string) string {
	return filepath.Join(stateDir, controlFileName)
}

func generateBearerToken() (string, error) {
	b := make([]byte, 24)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("generate control token: %w", err)
	}
	return hex.EncodeToString(b), nil
}

func writeControlFile(stateDir string, info ControlInfo) (string, error) {
	if err := fssec.EnsureOwnerOnlyDir(stateDir); err != nil {
		return "", fmt.Errorf("secure state dir: %w", err)
	}
	data, err := json.Marshal(info)
	if err != nil {
		return "", fmt.Errorf("marshal control.json: %w", err)
	}
	path := controlFilePath(stateDir)
	if err := fssec.WriteFileOwnerOnly(path, data); err != nil {
		return "", fmt.Errorf("write control.json: %w", err)
	}
	return path, nil
}

func readControlFile(stateDir string) (ControlInfo, error) {
	if stateDir == "" {
		var err error
		stateDir, err = DefaultStateDir()
		if err != nil {
			return ControlInfo{}, err
		}
	}
	path := controlFilePath(stateDir)
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return ControlInfo{}, fmt.Errorf("proxy-bridge is not running (missing %s)", path)
		}
		return ControlInfo{}, fmt.Errorf("read %s: %w", path, err)
	}
	var info ControlInfo
	if err := json.Unmarshal(data, &info); err != nil {
		return ControlInfo{}, fmt.Errorf("parse %s: %w", path, err)
	}
	if info.Addr == "" || info.Token == "" {
		return ControlInfo{}, fmt.Errorf("invalid %s: missing addr or token", path)
	}
	return info, nil
}

// FetchStatus queries the running daemon's local control API for a live StatusSnapshot.
func FetchStatus(ctx context.Context, stateDir string) (*StatusSnapshot, error) {
	info, err := readControlFile(stateDir)
	if err != nil {
		return nil, err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+info.Addr+"/status", nil)
	if err != nil {
		return nil, fmt.Errorf("build status request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+info.Token)

	client := &http.Client{Timeout: 5 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("connect to running proxy-bridge service: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, readControlError(resp)
	}

	var st StatusSnapshot
	if err := json.NewDecoder(resp.Body).Decode(&st); err != nil {
		return nil, fmt.Errorf("decode status response: %w", err)
	}
	return &st, nil
}

// Restart asks the running daemon to perform a full clean service restart and waits until ready.
func Restart(ctx context.Context, stateDir string) error {
	info, err := readControlFile(stateDir)
	if err != nil {
		return err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://"+info.Addr+"/restart", nil)
	if err != nil {
		return fmt.Errorf("build restart request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+info.Token)

	client := &http.Client{Timeout: 45 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("connect to running proxy-bridge service: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return readControlError(resp)
	}
	return nil
}

// UpdateSubscription asks the running daemon to fetch and hot-reload the subscription immediately.
func UpdateSubscription(ctx context.Context, stateDir string) (*SubscriptionUpdateResult, error) {
	info, err := readControlFile(stateDir)
	if err != nil {
		return nil, err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://"+info.Addr+"/subscription/update", nil)
	if err != nil {
		return nil, fmt.Errorf("build subscription update request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+info.Token)

	client := &http.Client{Timeout: 45 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("connect to running proxy-bridge service: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, readControlError(resp)
	}

	var res SubscriptionUpdateResult
	if err := json.NewDecoder(resp.Body).Decode(&res); err != nil {
		return nil, fmt.Errorf("decode subscription update response: %w", err)
	}
	return &res, nil
}

func readControlError(resp *http.Response) error {
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	var errPayload struct {
		Error string `json:"error"`
	}
	if json.Unmarshal(body, &errPayload) == nil && errPayload.Error != "" {
		return errors.New(errPayload.Error)
	}
	msg := strings.TrimSpace(string(body))
	if msg == "" {
		msg = http.StatusText(resp.StatusCode)
	}
	return fmt.Errorf("control API returned HTTP %d: %s", resp.StatusCode, msg)
}

func startControlServer(
	token string,
	statusFn func(context.Context) (*StatusSnapshot, error),
	restartFn func(context.Context) error,
	updateSubFn func(context.Context) (*SubscriptionUpdateResult, error),
) (addr string, srv *http.Server, err error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return "", nil, fmt.Errorf("bind control server: %w", err)
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/status", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			writeControlJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
			return
		}
		if !authorizedBearer(r, token) {
			writeControlJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
			return
		}
		st, err := statusFn(r.Context())
		if err != nil {
			writeControlJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		writeControlJSON(w, http.StatusOK, st)
	})

	mux.HandleFunc("/restart", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeControlJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
			return
		}
		if !authorizedBearer(r, token) {
			writeControlJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
			return
		}
		if err := restartFn(r.Context()); err != nil {
			writeControlJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		writeControlJSON(w, http.StatusOK, map[string]string{"status": "restarted"})
	})

	subUpdateHandler := func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeControlJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
			return
		}
		if !authorizedBearer(r, token) {
			writeControlJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
			return
		}
		res, err := updateSubFn(r.Context())
		if err != nil {
			writeControlJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
			return
		}
		writeControlJSON(w, http.StatusOK, res)
	}
	mux.HandleFunc("/subscription/update", subUpdateHandler)
	mux.HandleFunc("/update-subscription", subUpdateHandler)

	srv = &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
	}
	go func() {
		_ = srv.Serve(ln)
	}()
	return ln.Addr().String(), srv, nil
}

func authorizedBearer(r *http.Request, expectedToken string) bool {
	auth := r.Header.Get("Authorization")
	const prefix = "Bearer "
	if !strings.HasPrefix(auth, prefix) {
		return false
	}
	got := strings.TrimPrefix(auth, prefix)
	return subtle.ConstantTimeCompare([]byte(got), []byte(expectedToken)) == 1
}

func writeControlJSON(w http.ResponseWriter, status int, v any) {
	var buf bytes.Buffer
	_ = json.NewEncoder(&buf).Encode(v)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(buf.Bytes())
}
