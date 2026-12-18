package sub

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"

	"github.com/tlsenjoyer/proxy-bridge/internal/config"
	"github.com/tlsenjoyer/proxy-bridge/internal/fssec"
	"gopkg.in/yaml.v3"
)

const maxSubscriptionBytes = 16 << 20

// UserAgent is sent on every subscription request. The "mihomo" token makes panels that pick the
// response format from the User-Agent (e.g. Remnawave) serve Mihomo YAML.
const UserAgent = "proxy-bridge (mihomo)"

// Subscription holds the parsed proxy nodes from a Mihomo YAML subscription.
type Subscription struct {
	Proxies []map[string]any
	Raw     []byte
}

// Fetch downloads and parses a Mihomo YAML subscription without leaking the URL on error.
func Fetch(ctx context.Context, client *http.Client, subURL string) (*Subscription, error) {
	if client == nil {
		client = http.DefaultClient
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, subURL, nil)
	if err != nil {
		return nil, errors.New("build subscription request: invalid URL")
	}
	req.Header.Set("User-Agent", UserAgent)
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("fetch subscription: %w", sanitizeURLError(err))
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("fetch subscription: unexpected HTTP status %d", resp.StatusCode)
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxSubscriptionBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read subscription body: %w", sanitizeURLError(err))
	}
	if len(body) > maxSubscriptionBytes {
		return nil, fmt.Errorf("subscription exceeds %d bytes limit", maxSubscriptionBytes)
	}

	return Parse(body)
}

// Parse decodes a Mihomo YAML subscription, requiring an explicit proxies list
// and ignoring subscription rules and proxy-groups.
func Parse(data []byte) (*Subscription, error) {
	var doc yaml.Node
	if err := yaml.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("parse subscription yaml: %w", err)
	}
	if doc.Kind != yaml.DocumentNode || len(doc.Content) == 0 {
		return nil, errors.New("subscription is empty or not a YAML document")
	}
	root := doc.Content[0]
	if root.Kind != yaml.MappingNode {
		return nil, errors.New("subscription must be a YAML mapping with explicit proxies list (Base64/non-YAML rejected)")
	}

	var proxiesNode *yaml.Node
	for i := 0; i+1 < len(root.Content); i += 2 {
		if root.Content[i].Value == "proxies" {
			proxiesNode = root.Content[i+1]
			break
		}
	}
	if proxiesNode == nil || proxiesNode.Kind != yaml.SequenceNode {
		return nil, errors.New("subscription must contain an explicit YAML 'proxies' list")
	}

	proxies := make([]map[string]any, 0, len(proxiesNode.Content))
	for idx, item := range proxiesNode.Content {
		if item.Kind != yaml.MappingNode {
			return nil, fmt.Errorf("subscription proxies[%d] must be a mapping", idx)
		}
		var m map[string]any
		if err := item.Decode(&m); err != nil {
			return nil, fmt.Errorf("decode subscription proxies[%d]: %w", idx, err)
		}
		proxies = append(proxies, m)
	}

	return &Subscription{
		Proxies: proxies,
		Raw:     bytes.Clone(data),
	}, nil
}

// SaveFile persists the raw valid subscription YAML to path with owner-only permissions.
func SaveFile(path string, s *Subscription) error {
	if s == nil || len(s.Raw) == 0 {
		return errors.New("cannot save empty subscription")
	}
	if err := fssec.EnsureOwnerOnlyDir(filepath.Dir(path)); err != nil {
		return fmt.Errorf("secure subscription cache dir: %w", err)
	}
	if err := fssec.WriteFileOwnerOnly(path, s.Raw); err != nil {
		return fmt.Errorf("write subscription cache: %w", err)
	}
	return nil
}

// LoadFile reads and strictly parses a cached Mihomo YAML subscription from disk.
func LoadFile(path string) (*Subscription, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("read cached subscription: %w", err)
	}
	defer f.Close()

	data, err := io.ReadAll(io.LimitReader(f, maxSubscriptionBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read cached subscription: %w", err)
	}
	if len(data) > maxSubscriptionBytes {
		return nil, fmt.Errorf("cached subscription exceeds %d bytes limit", maxSubscriptionBytes)
	}
	return Parse(data)
}

// SelectBridges extracts bridge node definitions in the exact order requested by bridgeNames.
// Missing bridge names are returned separately so callers can log warnings.
func SelectBridges(s *Subscription, bridgeNames []string) (selected []map[string]any, missing []string) {
	byName := make(map[string]map[string]any, len(s.Proxies))
	for _, p := range s.Proxies {
		name, ok := p["name"].(string)
		if !ok || name == "" || config.IsReservedProxyName(name) {
			continue
		}
		if _, exists := byName[name]; !exists {
			byName[name] = p
		}
	}

	for _, name := range bridgeNames {
		node, ok := byName[name]
		if !ok {
			missing = append(missing, name)
			continue
		}
		selected = append(selected, cloneNode(node))
	}
	return selected, missing
}

// routingKeys are Mihomo node options that steer where a node's own traffic goes. Routing is owned
// by the service, so they are dropped from provider nodes.
var routingKeys = []string{"dialer-proxy", "interface-name", "routing-mark"}

func cloneNode(src map[string]any) map[string]any {
	dst := make(map[string]any, len(src))
	for k, v := range src {
		dst[k] = v
	}
	for _, k := range routingKeys {
		delete(dst, k)
	}
	return dst
}

func sanitizeURLError(err error) error {
	var ue *url.Error
	if errors.As(err, &ue) && ue.Err != nil {
		return fmt.Errorf("%s failed: %w", ue.Op, ue.Err)
	}
	return err
}
