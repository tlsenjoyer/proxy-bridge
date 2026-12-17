package mihomo

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// ProxyHistoryEntry represents a single Mihomo health-check delay measurement.
type ProxyHistoryEntry struct {
	Time  string `json:"time"`
	Delay int    `json:"delay"`
}

// ProxyInfo holds per-proxy or per-group runtime metadata from Mihomo GET /proxies.
type ProxyInfo struct {
	Name    string              `json:"name"`
	Type    string              `json:"type"`
	Alive   bool                `json:"alive"`
	Now     string              `json:"now"`
	All     []string            `json:"all"`
	History []ProxyHistoryEntry `json:"history"`
}

// ProxyStatuses queries Mihomo GET /proxies and returns the bridges group selection plus all proxy entries.
func (p *Process) ProxyStatuses(ctx context.Context) (selected string, proxies map[string]ProxyInfo, err error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, p.ControllerURL()+"/proxies", nil)
	if err != nil {
		return "", nil, fmt.Errorf("build list proxies request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+p.secret)

	resp, err := p.httpClient.Do(req)
	if err != nil {
		return "", nil, fmt.Errorf("query mihomo proxies: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return "", nil, fmt.Errorf("query mihomo proxies: unexpected status %d (%s)", resp.StatusCode, strings.TrimSpace(string(body)))
	}

	var payload struct {
		Proxies map[string]ProxyInfo `json:"proxies"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&payload); err != nil {
		return "", nil, fmt.Errorf("decode mihomo proxies: %w", err)
	}
	if grp, ok := payload.Proxies["bridges"]; ok {
		selected = grp.Now
	}
	return selected, payload.Proxies, nil
}

// TestProxyDelay runs an on-demand Mihomo delay test for proxyName against checkURL.
func (p *Process) TestProxyDelay(ctx context.Context, proxyName, checkURL string, timeout time.Duration) (int, error) {
	if timeout <= 0 {
		timeout = 3 * time.Second
	}
	ms := int(timeout.Milliseconds())
	if ms < 100 {
		ms = 100
	}
	q := url.Values{}
	q.Set("timeout", strconv.Itoa(ms))
	q.Set("url", checkURL)

	endpoint := fmt.Sprintf("%s/proxies/%s/delay?%s", p.ControllerURL(), url.PathEscape(proxyName), q.Encode())
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return 0, fmt.Errorf("build delay request for %q: %w", proxyName, err)
	}
	req.Header.Set("Authorization", "Bearer "+p.secret)

	client := &http.Client{Timeout: timeout + time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return 0, fmt.Errorf("delay test %q: %w", proxyName, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return 0, fmt.Errorf("delay test %q failed: HTTP %d (%s)", proxyName, resp.StatusCode, strings.TrimSpace(string(body)))
	}

	var out struct {
		Delay int `json:"delay"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return 0, fmt.Errorf("decode delay response for %q: %w", proxyName, err)
	}
	return out.Delay, nil
}

// SetSlotGate switches gate-<slotName> between egress-<slotName> (allow=true) and REJECT (allow=false).
func (p *Process) SetSlotGate(ctx context.Context, slotName string, allow bool) error {
	target := "REJECT"
	if allow {
		target = "egress-" + slotName
	}

	payload, err := json.Marshal(struct {
		Name string `json:"name"`
	}{Name: target})
	if err != nil {
		return fmt.Errorf("marshal gate switch payload: %w", err)
	}

	endpoint := fmt.Sprintf("%s/proxies/%s", p.ControllerURL(), url.PathEscape("gate-"+slotName))
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, endpoint, bytes.NewReader(payload))
	if err != nil {
		return fmt.Errorf("build gate switch request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+p.secret)
	req.Header.Set("Content-Type", "application/json")

	resp, err := p.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("switch gate for slot %q: %w", slotName, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusNoContent && resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return fmt.Errorf("switch gate for slot %q: unexpected status %d (%s)", slotName, resp.StatusCode, strings.TrimSpace(string(body)))
	}
	return nil
}

// CloseSlotConnections closes all active Mihomo connections belonging to slot-<slotName>.
func (p *Process) CloseSlotConnections(ctx context.Context, slotName string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, p.ControllerURL()+"/connections", nil)
	if err != nil {
		return fmt.Errorf("build list connections request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+p.secret)

	resp, err := p.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("list connections for slot %q: %w", slotName, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return fmt.Errorf("list connections for slot %q: unexpected status %d (%s)", slotName, resp.StatusCode, strings.TrimSpace(string(body)))
	}

	var conns struct {
		Connections []struct {
			ID       string `json:"id"`
			Metadata struct {
				InboundName string `json:"inboundName"`
			} `json:"metadata"`
		} `json:"connections"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&conns); err != nil {
		return fmt.Errorf("decode connections for slot %q: %w", slotName, err)
	}

	wantInbound := "slot-" + slotName
	var errs []error
	for _, conn := range conns.Connections {
		if conn.Metadata.InboundName != wantInbound || conn.ID == "" {
			continue
		}
		if err := p.deleteConnection(ctx, conn.ID); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

func (p *Process) deleteConnection(ctx context.Context, id string) error {
	endpoint := fmt.Sprintf("%s/connections/%s", p.ControllerURL(), url.PathEscape(id))
	req, err := http.NewRequestWithContext(ctx, http.MethodDelete, endpoint, nil)
	if err != nil {
		return fmt.Errorf("build delete connection request %q: %w", id, err)
	}
	req.Header.Set("Authorization", "Bearer "+p.secret)

	resp, err := p.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("close connection %q: %w", id, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusNoContent && resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusNotFound {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return fmt.Errorf("close connection %q: unexpected status %d (%s)", id, resp.StatusCode, strings.TrimSpace(string(body)))
	}
	return nil
}

// ReloadConfig writes configYAML to a staged file and hot-reloads Mihomo via PUT /configs?force=true.
// Existing unchanged listeners and active connections remain uninterrupted, and invalid configs leave the running state intact.
func (p *Process) ReloadConfig(ctx context.Context, configYAML []byte) error {
	if p == nil || p.workDir == "" {
		return errors.New("mihomo process not initialized")
	}
	nextPath := filepath.Join(p.workDir, "mihomo.yaml.next")
	if err := writeFileAtomic(nextPath, configYAML, 0o600); err != nil {
		return fmt.Errorf("write staged mihomo config: %w", err)
	}
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(nextPath)
		}
	}()

	payload, err := json.Marshal(struct {
		Path string `json:"path"`
	}{Path: nextPath})
	if err != nil {
		return fmt.Errorf("marshal reload payload: %w", err)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPut, p.ControllerURL()+"/configs?force=true", bytes.NewReader(payload))
	if err != nil {
		return fmt.Errorf("build reload config request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+p.secret)
	req.Header.Set("Content-Type", "application/json")

	resp, err := p.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("reload mihomo config: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusNoContent && resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return fmt.Errorf("reload mihomo config: unexpected status %d (%s)", resp.StatusCode, strings.TrimSpace(string(body)))
	}

	livePath := filepath.Join(p.workDir, "mihomo.yaml")
	if err := os.Rename(nextPath, livePath); err != nil {
		return fmt.Errorf("commit mihomo.yaml: %w", err)
	}
	cleanup = false
	return nil
}
