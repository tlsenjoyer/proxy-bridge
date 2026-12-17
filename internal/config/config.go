package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

const (
	DefaultSubRefreshInterval = time.Hour
	DefaultBridgeCheckURL     = "http://www.gstatic.com/generate_204"
	DefaultBridgeCheckInt     = 30 * time.Second
	DefaultCountryCheckInt    = 5 * time.Minute
	DefaultGeoService1        = "https://api.country.is/"
	DefaultGeoService2        = "https://ipinfo.io/json"
)

var (
	slotNameRe    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*$`)
	countryCodeRe = regexp.MustCompile(`^[A-Za-z]{2}$`)
)

// Config represents the shared proxy-bridge configuration file.
type Config struct {
	Subscription SubscriptionConfig `yaml:"subscription"`
	Bridges      []string           `yaml:"bridges"`
	BridgeCheck  BridgeCheckConfig  `yaml:"bridge_check"`
	CountryCheck CountryCheckConfig `yaml:"country_check"`
	Slots        []SlotConfig       `yaml:"slots"`
}

// SubscriptionConfig configures the remote Mihomo YAML subscription.
type SubscriptionConfig struct {
	URL                string        `yaml:"url"`
	RefreshInterval    time.Duration `yaml:"refresh_interval"`
	refreshIntervalSet bool
}

// UnmarshalYAML tracks whether refresh_interval was explicitly provided so 0s is rejected rather than defaulted.
func (s *SubscriptionConfig) UnmarshalYAML(value *yaml.Node) error {
	if value.Kind != yaml.MappingNode {
		return errors.New("subscription must be a YAML mapping")
	}
	for i := 0; i+1 < len(value.Content); i += 2 {
		key := value.Content[i].Value
		val := value.Content[i+1]
		switch key {
		case "url":
			if err := val.Decode(&s.URL); err != nil {
				return err
			}
		case "refresh_interval":
			if err := val.Decode(&s.RefreshInterval); err != nil {
				return err
			}
			s.refreshIntervalSet = true
		default:
			return fmt.Errorf("field %s not found in type config.SubscriptionConfig", key)
		}
	}
	return nil
}

// BridgeCheckConfig configures Mihomo bridge availability checks.
type BridgeCheckConfig struct {
	URL         string        `yaml:"url"`
	Interval    time.Duration `yaml:"interval"`
	intervalSet bool
}

// UnmarshalYAML tracks whether interval was explicitly provided so 0s is rejected rather than defaulted.
func (b *BridgeCheckConfig) UnmarshalYAML(value *yaml.Node) error {
	if value.Kind != yaml.MappingNode {
		return errors.New("bridge_check must be a YAML mapping")
	}
	for i := 0; i+1 < len(value.Content); i += 2 {
		key := value.Content[i].Value
		val := value.Content[i+1]
		switch key {
		case "url":
			if err := val.Decode(&b.URL); err != nil {
				return err
			}
		case "interval":
			if err := val.Decode(&b.Interval); err != nil {
				return err
			}
			b.intervalSet = true
		default:
			return fmt.Errorf("field %s not found in type config.BridgeCheckConfig", key)
		}
	}
	return nil
}

// CountryCheckConfig configures slot exit IP geolocation checks.
type CountryCheckConfig struct {
	Interval    time.Duration `yaml:"interval"`
	Services    []string      `yaml:"services"`
	intervalSet bool
	servicesSet bool
}

// UnmarshalYAML tracks whether interval and services were explicitly provided so invalid values are rejected rather than defaulted.
func (c *CountryCheckConfig) UnmarshalYAML(value *yaml.Node) error {
	if value.Kind != yaml.MappingNode {
		return errors.New("country_check must be a YAML mapping")
	}
	for i := 0; i+1 < len(value.Content); i += 2 {
		key := value.Content[i].Value
		val := value.Content[i+1]
		switch key {
		case "interval":
			if err := val.Decode(&c.Interval); err != nil {
				return err
			}
			c.intervalSet = true
		case "services":
			if err := val.Decode(&c.Services); err != nil {
				return err
			}
			c.servicesSet = true
		default:
			return fmt.Errorf("field %s not found in type config.CountryCheckConfig", key)
		}
	}
	return nil
}

// SlotConfig defines a persistent local proxy slot for a browser profile.
type SlotConfig struct {
	Name            string    `yaml:"name"`
	Port            int       `yaml:"port"`
	ExitProxy       string    `yaml:"exit_proxy"`
	Country         string    `yaml:"country"`
	ParsedExitProxy ExitProxy `yaml:"-"`
}

// ExitProxy holds the parsed components of an exit proxy string.
type ExitProxy struct {
	Scheme   string
	Host     string
	Port     int
	Username string
	Password string
}

// Redacted returns the scheme, host, and port without credentials.
func (e ExitProxy) Redacted() string {
	return fmt.Sprintf("%s://%s:%d", e.Scheme, e.Host, e.Port)
}

// LoadFile reads, parses, and validates a config.yaml file from disk.
func LoadFile(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read config: %w", err)
	}
	return Parse(data)
}

// Parse decodes and validates YAML config bytes, applying defaults.
func Parse(data []byte) (*Config, error) {
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)

	var cfg Config
	if err := dec.Decode(&cfg); err != nil {
		if errors.Is(err, io.EOF) {
			return nil, errors.New("config is empty")
		}
		return nil, fmt.Errorf("parse config yaml: %w", err)
	}

	if err := cfg.validateAndNormalize(); err != nil {
		return nil, err
	}
	return &cfg, nil
}

func (c *Config) validateAndNormalize() error {
	if err := validateHTTPURL(c.Subscription.URL, "subscription.url", true); err != nil {
		return err
	}
	c.Subscription.URL = strings.TrimSpace(c.Subscription.URL)
	if !c.Subscription.refreshIntervalSet && c.Subscription.RefreshInterval == 0 {
		c.Subscription.RefreshInterval = DefaultSubRefreshInterval
	} else if c.Subscription.RefreshInterval <= 0 {
		return errors.New("subscription.refresh_interval must be positive")
	}

	if strings.TrimSpace(c.BridgeCheck.URL) == "" {
		c.BridgeCheck.URL = DefaultBridgeCheckURL
	} else {
		if err := validateHTTPURL(c.BridgeCheck.URL, "bridge_check.url", false); err != nil {
			return err
		}
		c.BridgeCheck.URL = strings.TrimSpace(c.BridgeCheck.URL)
	}
	if !c.BridgeCheck.intervalSet && c.BridgeCheck.Interval == 0 {
		c.BridgeCheck.Interval = DefaultBridgeCheckInt
	} else if c.BridgeCheck.Interval <= 0 {
		return errors.New("bridge_check.interval must be positive")
	}

	if !c.CountryCheck.intervalSet && c.CountryCheck.Interval == 0 {
		c.CountryCheck.Interval = DefaultCountryCheckInt
	} else if c.CountryCheck.Interval <= 0 {
		return errors.New("country_check.interval must be positive")
	}
	if !c.CountryCheck.servicesSet && len(c.CountryCheck.Services) == 0 {
		c.CountryCheck.Services = []string{DefaultGeoService1, DefaultGeoService2}
	}
	if len(c.CountryCheck.Services) != 2 {
		return errors.New("country_check.services must contain exactly 2 URLs")
	}
	for i, svc := range c.CountryCheck.Services {
		if err := validateHTTPURL(svc, fmt.Sprintf("country_check.services[%d]", i), true); err != nil {
			return err
		}
		c.CountryCheck.Services[i] = strings.TrimSpace(svc)
	}

	seenBridges := make(map[string]struct{}, len(c.Bridges))
	for i, b := range c.Bridges {
		trimmed := strings.TrimSpace(b)
		if trimmed == "" {
			return fmt.Errorf("bridges[%d] must not be empty", i)
		}
		if IsReservedProxyName(trimmed) {
			return fmt.Errorf("bridges[%d] name %q is reserved", i, trimmed)
		}
		if _, dup := seenBridges[trimmed]; dup {
			return fmt.Errorf("duplicate bridge name %q", trimmed)
		}
		seenBridges[trimmed] = struct{}{}
		c.Bridges[i] = trimmed
	}

	if len(c.Slots) == 0 {
		return errors.New("slots must contain at least one slot")
	}

	seenNames := make(map[string]struct{}, len(c.Slots))
	seenPorts := make(map[int]string, len(c.Slots))

	for i := range c.Slots {
		slot := &c.Slots[i]
		slot.Name = strings.TrimSpace(slot.Name)
		if slot.Name == "" {
			return fmt.Errorf("slots[%d].name is required", i)
		}
		if !slotNameRe.MatchString(slot.Name) {
			return fmt.Errorf("slots[%d].name %q contains invalid characters", i, slot.Name)
		}
		if strings.EqualFold(slot.Name, "internal-probe") {
			return fmt.Errorf("slots[%d].name %q is reserved", i, slot.Name)
		}
		nameKey := strings.ToLower(slot.Name)
		if _, dup := seenNames[nameKey]; dup {
			return fmt.Errorf("duplicate slot name %q", slot.Name)
		}
		seenNames[nameKey] = struct{}{}

		if slot.Port < 1 || slot.Port > 65535 {
			return fmt.Errorf("slot %q port %d must be between 1 and 65535", slot.Name, slot.Port)
		}
		if prevName, dup := seenPorts[slot.Port]; dup {
			return fmt.Errorf("duplicate slot port %d (used by %q and %q)", slot.Port, prevName, slot.Name)
		}
		seenPorts[slot.Port] = slot.Name

		parsed, err := ParseExitProxy(slot.ExitProxy)
		if err != nil {
			return fmt.Errorf("slot %q exit: %w", slot.Name, err)
		}
		slot.ParsedExitProxy = parsed

		slot.Country = strings.ToUpper(strings.TrimSpace(slot.Country))
		if slot.Country == "" {
			return fmt.Errorf("slot %q country is required", slot.Name)
		}
		if !countryCodeRe.MatchString(slot.Country) {
			return fmt.Errorf("slot %q country %q must be a 2-letter ISO code", slot.Name, slot.Country)
		}
	}
	return nil
}

// IsReservedProxyName reports whether a subscription node may not be used as a bridge: either a
// Mihomo built-in policy name or a name that collides with a proxy or group generated by the service
// ("bridges", "gate-<slot>", "exit-<slot>"). Matching is case-insensitive.
func IsReservedProxyName(name string) bool {
	upper := strings.ToUpper(strings.TrimSpace(name))
	switch upper {
	case "DIRECT", "REJECT", "REJECT-DROP", "PASS", "COMPATIBLE", "BRIDGES":
		return true
	}
	return strings.HasPrefix(upper, "GATE-") || strings.HasPrefix(upper, "EXIT-")
}

func validateHTTPURL(raw, field string, redactURL bool) error {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return fmt.Errorf("%s is required", field)
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		if redactURL {
			return fmt.Errorf("%s is not a valid URL", field)
		}
		return fmt.Errorf("%s is not a valid URL: %w", field, err)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return fmt.Errorf("%s must use http:// or https:// scheme", field)
	}
	if u.Host == "" {
		return fmt.Errorf("%s must include a host", field)
	}
	return nil
}

// ParseExitProxy parses a residential proxy string with required scheme (socks5, http, https)
// and one of: login:pass@host:port, host:port:login:pass, or host:port.
// Validation errors never include credentials or the raw input string.
func ParseExitProxy(raw string) (ExitProxy, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ExitProxy{}, errors.New("exit proxy is required")
	}

	idx := strings.Index(trimmed, "://")
	if idx < 0 {
		return ExitProxy{}, errors.New("exit proxy must include a scheme (socks5://, http://, or https://)")
	}

	scheme := strings.ToLower(trimmed[:idx])
	switch scheme {
	case "socks5", "http", "https":
	default:
		return ExitProxy{}, fmt.Errorf("unsupported exit scheme %q (allowed: socks5, http, https)", scheme)
	}

	rest := trimmed[idx+3:]
	if rest == "" {
		return ExitProxy{}, errors.New("exit proxy address is required")
	}

	var host, portStr, username, password string

	if at := strings.LastIndex(rest, "@"); at >= 0 {
		addrPart := rest[at+1:]
		if h, pStr, addrErr := splitValidHostPort(addrPart); addrErr == nil {
			if p, pErr := strconv.Atoi(pStr); pErr == nil && p >= 1 && p <= 65535 {
				authPart := rest[:at]
				colon := strings.Index(authPart, ":")
				if colon < 0 {
					return ExitProxy{}, errors.New("exit proxy credentials must be in login:pass format")
				}
				username = authPart[:colon]
				password = authPart[colon+1:]
				if username == "" {
					return ExitProxy{}, errors.New("exit proxy username must not be empty")
				}
				return ExitProxy{
					Scheme:   scheme,
					Host:     h,
					Port:     p,
					Username: username,
					Password: password,
				}, nil
			}
		}
	}

	var err error
	host, portStr, username, password, err = splitHostPortOrAuth(rest)
	if err != nil {
		return ExitProxy{}, err
	}

	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return ExitProxy{}, errors.New("exit proxy port must be between 1 and 65535")
	}

	return ExitProxy{
		Scheme:   scheme,
		Host:     host,
		Port:     port,
		Username: username,
		Password: password,
	}, nil
}

func splitValidHostPort(addr string) (string, string, error) {
	if strings.ContainsAny(addr, "/?# \t\r\n") {
		return "", "", errors.New("exit proxy host:port contains invalid characters")
	}
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil || host == "" || portStr == "" {
		return "", "", errors.New("exit proxy address must be host:port")
	}
	return host, portStr, nil
}

func splitHostPortOrAuth(rest string) (host, portStr, username, password string, err error) {
	if strings.HasPrefix(rest, "[") {
		closeIdx := strings.Index(rest, "]")
		if closeIdx < 0 {
			return "", "", "", "", errors.New("invalid bracketed host in exit proxy")
		}
		host = rest[1:closeIdx]
		after := rest[closeIdx+1:]
		if !strings.HasPrefix(after, ":") {
			return "", "", "", "", errors.New("exit proxy address must include :port")
		}
		parts := strings.SplitN(after[1:], ":", 3)
		switch len(parts) {
		case 1:
			portStr = parts[0]
		case 3:
			portStr, username, password = parts[0], parts[1], parts[2]
			if username == "" {
				return "", "", "", "", errors.New("exit proxy username must not be empty")
			}
		default:
			return "", "", "", "", errors.New("exit proxy must be host:port or host:port:login:pass")
		}
	} else {
		parts := strings.SplitN(rest, ":", 4)
		switch len(parts) {
		case 2:
			host, portStr = parts[0], parts[1]
		case 4:
			host, portStr, username, password = parts[0], parts[1], parts[2], parts[3]
			if username == "" {
				return "", "", "", "", errors.New("exit proxy username must not be empty")
			}
		default:
			return "", "", "", "", errors.New("exit proxy must be host:port or host:port:login:pass")
		}
	}
	if host == "" || strings.ContainsAny(host, "/?# \t\r\n") || strings.ContainsAny(portStr, "/?# \t\r\n") {
		return "", "", "", "", errors.New("exit proxy host:port is invalid")
	}
	return host, portStr, username, password, nil
}
