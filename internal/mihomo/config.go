package mihomo

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"net"
	"os"
	"strings"

	"github.com/tlsenjoyer/proxy-bridge/internal/config"
	"gopkg.in/yaml.v3"
)

// EnvTrustedCAFile is a test hook: path to a PEM file whose certificates Mihomo trusts in addition
// to the system roots (rendered as Mihomo's "custom-certifactes"). It lets end-to-end tests use
// self-signed https exit proxies without any user-facing option to disable certificate checks.
const EnvTrustedCAFile = "PROXY_BRIDGE_TEST_CA_FILE"

// ProbeConfig configures Mihomo's loopback-only internal-probe listener used for country checks.
type ProbeConfig struct {
	Port   int
	Secret string
}

// ReserveProbe allocates an ephemeral 127.0.0.1 TCP port and random secret for the internal probe listener.
func ReserveProbe() (ProbeConfig, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return ProbeConfig{}, fmt.Errorf("allocate probe port: %w", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()

	b := make([]byte, 24)
	if _, err := rand.Read(b); err != nil {
		return ProbeConfig{}, fmt.Errorf("generate probe secret: %w", err)
	}
	return ProbeConfig{
		Port:   port,
		Secret: hex.EncodeToString(b),
	}, nil
}

// BuildConfig renders a Mihomo YAML configuration for the given proxy-bridge config,
// ordered subscription bridge nodes, local external-controller settings, and internal-probe listener.
func BuildConfig(cfg *config.Config, bridges []map[string]any, controllerAddr, controllerSecret string, probe ProbeConfig) ([]byte, error) {
	if probe.Port < 1 || probe.Port > 65535 || probe.Secret == "" {
		return nil, errors.New("valid internal probe port and secret are required")
	}

	listeners := make([]map[string]any, 0, len(cfg.Slots)+1)
	proxies := make([]map[string]any, 0, len(bridges)+len(cfg.Slots))
	proxyGroups := make([]map[string]any, 0, 1+len(cfg.Slots))
	probeUsers := make([]map[string]any, 0, len(cfg.Slots))
	probeRules := make([]string, 0, len(cfg.Slots))
	slotRules := make([]string, 0, len(cfg.Slots))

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

	checkInterval := int(math.Ceil(cfg.BridgeCheck.Interval.Seconds()))
	if checkInterval < 1 {
		checkInterval = 1
	}

	proxyGroups = append(proxyGroups, map[string]any{
		"name":     "bridges",
		"type":     "fallback",
		"url":      cfg.BridgeCheck.URL,
		"interval": checkInterval,
		"lazy":     false,
		"proxies":  bridgeNames,
	})

	for _, slot := range cfg.Slots {
		listenerName := "slot-" + slot.Name
		exitName := "exit-" + slot.Name
		gateName := "gate-" + slot.Name
		probeUser := "probe-" + slot.Name

		listeners = append(listeners, map[string]any{
			"name":   listenerName,
			"type":   "mixed",
			"listen": "127.0.0.1",
			"port":   slot.Port,
			"udp":    true,
		})

		probeUsers = append(probeUsers, map[string]any{
			"username": probeUser,
			"password": probe.Secret,
		})

		exitNode := buildExitProxy(exitName, slot)
		proxies = append(proxies, exitNode)

		// REJECT must be index 0 so every slot starts blocked on cold start.
		proxyGroups = append(proxyGroups, map[string]any{
			"name":    gateName,
			"type":    "select",
			"proxies": []string{"REJECT", exitName},
		})

		probeRules = append(probeRules, fmt.Sprintf("IN-USER,%s,%s", probeUser, exitName))
		slotRules = append(slotRules, fmt.Sprintf("IN-NAME,%s,%s", listenerName, gateName))
	}

	listeners = append(listeners, map[string]any{
		"name":   "internal-probe",
		"type":   "mixed",
		"listen": "127.0.0.1",
		"port":   probe.Port,
		"udp":    false,
		"users":  probeUsers,
	})

	rules := make([]string, 0, len(probeRules)+len(slotRules)+1)
	rules = append(rules, probeRules...)
	rules = append(rules, slotRules...)
	rules = append(rules, "MATCH,REJECT")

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
		"listeners":    listeners,
		"proxies":      proxies,
		"proxy-groups": proxyGroups,
		"rules":        rules,
	}

	if caPath := os.Getenv(EnvTrustedCAFile); caPath != "" {
		pem, err := os.ReadFile(caPath)
		if err != nil {
			return nil, fmt.Errorf("read %s: %w", EnvTrustedCAFile, err)
		}
		doc["custom-certifactes"] = []string{string(pem)}
	}

	out, err := yaml.Marshal(doc)
	if err != nil {
		return nil, fmt.Errorf("marshal mihomo config: %w", err)
	}
	return out, nil
}

func buildExitProxy(name string, slot config.SlotConfig) map[string]any {
	eg := slot.ParsedExitProxy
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
