package mihomo

import (
	"fmt"
	"math"
	"strings"

	"github.com/tlsenjoyer/proxy-bridge/internal/config"
	"gopkg.in/yaml.v3"
)

// BuildConfig renders a Mihomo YAML configuration for the given proxy-bridge config,
// ordered subscription bridge nodes, and local external-controller settings.
func BuildConfig(cfg *config.Config, bridges []map[string]any, controllerAddr, controllerSecret string) ([]byte, error) {
	listeners := make([]map[string]any, 0, len(cfg.Slots))
	proxies := make([]map[string]any, 0, len(bridges)+len(cfg.Slots))
	rules := make([]string, 0, len(cfg.Slots)+1)

	bridgeNames := make([]string, 0, len(bridges))
	for _, b := range bridges {
		name, ok := b["name"].(string)
		if !ok || name == "" || isReservedProxyName(name) {
			continue
		}
		proxies = append(proxies, b)
		bridgeNames = append(bridgeNames, name)
	}
	if len(bridgeNames) == 0 {
		bridgeNames = []string{"REJECT"}
	}

	for _, slot := range cfg.Slots {
		listenerName := "slot-" + slot.Name
		egressName := "egress-" + slot.Name

		listeners = append(listeners, map[string]any{
			"name":   listenerName,
			"type":   "mixed",
			"listen": "127.0.0.1",
			"port":   slot.Port,
			"udp":    true,
		})

		egressNode := buildEgressProxy(egressName, slot)
		proxies = append(proxies, egressNode)

		rules = append(rules, fmt.Sprintf("IN-NAME,%s,%s", listenerName, egressName))
	}
	rules = append(rules, "MATCH,REJECT")

	checkInterval := int(math.Ceil(cfg.BridgeCheck.Interval.Seconds()))
	if checkInterval < 1 {
		checkInterval = 1
	}

	doc := map[string]any{
		"mixed-port":          0,
		"allow-lan":           false,
		"mode":                "rule",
		"ipv6":                false,
		"log-level":           "warning",
		"external-controller": controllerAddr,
		"secret":              controllerSecret,
		"profile": map[string]any{
			"store-selected": true,
		},
		"listeners": listeners,
		"proxies":   proxies,
		"proxy-groups": []map[string]any{
			{
				"name":     "bridges",
				"type":     "fallback",
				"url":      cfg.BridgeCheck.URL,
				"interval": checkInterval,
				"lazy":     false,
				"proxies":  bridgeNames,
			},
		},
		"rules": rules,
	}

	out, err := yaml.Marshal(doc)
	if err != nil {
		return nil, fmt.Errorf("marshal mihomo config: %w", err)
	}
	return out, nil
}

func buildEgressProxy(name string, slot config.SlotConfig) map[string]any {
	eg := slot.ParsedEgress
	node := map[string]any{
		"name":         name,
		"server":       eg.Host,
		"port":         eg.Port,
		"dialer-proxy": "bridges",
	}

	switch eg.Scheme {
	case "socks5":
		node["type"] = "socks5"
		node["udp"] = true
	case "http":
		node["type"] = "http"
		node["udp"] = false
	case "https":
		node["type"] = "http"
		node["tls"] = true
		node["udp"] = false
		if slot.SkipCertVerify {
			node["skip-cert-verify"] = true
		}
	}

	if eg.Username != "" {
		node["username"] = eg.Username
	}
	if eg.Password != "" {
		node["password"] = eg.Password
	}
	return node
}

func isReservedProxyName(name string) bool {
	switch strings.ToUpper(strings.TrimSpace(name)) {
	case "DIRECT", "REJECT", "REJECT-DROP", "PASS", "COMPATIBLE":
		return true
	default:
		return false
	}
}
