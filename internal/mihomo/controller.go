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
	"strings"
)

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
