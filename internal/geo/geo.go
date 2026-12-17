package geo

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
)

const maxGeoResponseBytes = 64 * 1024

var isoCountryRe = regexp.MustCompile(`^[A-Za-z]{2}$`)

// ServiceResult holds the outcome of querying a single geolocation service for a slot.
type ServiceResult struct {
	Service string `json:"service"`
	IP      string `json:"ip,omitempty"`
	Country string `json:"country,omitempty"`
	Error   string `json:"error,omitempty"`
}

// Decision is the result of applying the ADR 0003 country gate decision table.
type Decision struct {
	Allow   bool
	Reason  string
	ExitIP  string
	Results []ServiceResult
}

// ParseResponse extracts IP and normalized 2-letter ISO country code from a geo service JSON payload.
func ParseResponse(body []byte) (ip, country string, err error) {
	var raw struct {
		IP           string `json:"ip"`
		Query        string `json:"query"`
		Country      string `json:"country"`
		CountryCode  string `json:"country_code"`
		CountryCamel string `json:"countryCode"`
	}
	if err := json.Unmarshal(body, &raw); err != nil {
		return "", "", fmt.Errorf("invalid json: %w", err)
	}

	ip = firstNonEmpty(raw.IP, raw.Query)
	countryRaw := firstNonEmpty(raw.Country, raw.CountryCode, raw.CountryCamel)
	if countryRaw == "" {
		return ip, "", errors.New("country not present in response")
	}

	country = strings.ToUpper(countryRaw)
	if !isoCountryRe.MatchString(country) {
		return ip, "", fmt.Errorf("invalid country code %q", countryRaw)
	}
	return ip, country, nil
}

// Evaluate applies ADR 0003 rules to the results of the independent geo services (any number):
// the slot opens only if at least one service determined the country and every determined
// country equals the expected one; any other country, including services disagreeing with each
// other, or no determined country at all, blocks it.
func Evaluate(expectedCountry string, results []ServiceResult) Decision {
	expected := strings.ToUpper(strings.TrimSpace(expectedCountry))
	var exitIP string
	determined := make([]string, 0, len(results))

	for _, r := range results {
		if exitIP == "" && r.IP != "" {
			exitIP = r.IP
		}
		if r.Error == "" && r.Country != "" {
			determined = append(determined, strings.ToUpper(strings.TrimSpace(r.Country)))
		}
	}

	if len(determined) == 0 {
		return Decision{
			Allow:   false,
			Reason:  "no geo service determined country",
			ExitIP:  exitIP,
			Results: results,
		}
	}

	hasMismatch := false
	for _, c := range determined {
		if c != expected {
			hasMismatch = true
			break
		}
	}
	if hasMismatch {
		reason := fmt.Sprintf("country mismatch: expected %s", expected)
		if slices.Min(determined) != slices.Max(determined) {
			reason = fmt.Sprintf("geo services disagree (expected %s)", expected)
		}
		return Decision{
			Allow:   false,
			Reason:  reason,
			ExitIP:  exitIP,
			Results: results,
		}
	}

	return Decision{
		Allow:   true,
		ExitIP:  exitIP,
		Results: results,
	}
}

// CheckSlot queries all configured geo services through Mihomo's internal-probe listener
// for the given slot and evaluates whether the slot may pass client traffic.
func CheckSlot(ctx context.Context, probeAddr, probeUser, probeSecret, expectedCountry string, services []string, reqTimeout time.Duration) Decision {
	if reqTimeout <= 0 {
		reqTimeout = 10 * time.Second
	}

	proxyURL := &url.URL{
		Scheme: "http",
		Host:   probeAddr,
		User:   url.UserPassword(probeUser, probeSecret),
	}
	transport := &http.Transport{
		Proxy:             http.ProxyURL(proxyURL),
		DisableKeepAlives: true,
	}
	defer transport.CloseIdleConnections()

	client := &http.Client{
		Transport: transport,
		Timeout:   reqTimeout,
	}

	results := make([]ServiceResult, len(services))
	var wg sync.WaitGroup
	for i, svcURL := range services {
		wg.Add(1)
		go func(idx int, rawURL string) {
			defer wg.Done()
			results[idx] = querySingleService(ctx, client, rawURL, probeSecret)
		}(i, svcURL)
	}
	wg.Wait()

	return Evaluate(expectedCountry, results)
}

func querySingleService(ctx context.Context, client *http.Client, rawURL, secret string) ServiceResult {
	res := ServiceResult{
		Service: redactURL(rawURL),
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		res.Error = sanitizeError(err, secret)
		return res
	}
	req.Header.Set("Accept", "application/json")

	resp, err := client.Do(req)
	if err != nil {
		res.Error = sanitizeError(err, secret)
		return res
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		res.Error = fmt.Sprintf("HTTP %d", resp.StatusCode)
		return res
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxGeoResponseBytes))
	if err != nil {
		res.Error = sanitizeError(err, secret)
		return res
	}

	ip, country, err := ParseResponse(body)
	res.IP = ip
	if err != nil {
		res.Error = sanitizeError(err, secret)
		return res
	}
	res.Country = country
	return res
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if trimmed := strings.TrimSpace(v); trimmed != "" {
			return trimmed
		}
	}
	return ""
}

func redactURL(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return "<invalid-url>"
	}
	u.User = nil
	u.RawQuery = ""
	u.Fragment = ""
	return u.String()
}

func sanitizeError(err error, secret string) string {
	if err == nil {
		return ""
	}
	var ue *url.Error
	var msg string
	if errors.As(err, &ue) && ue.Err != nil {
		msg = fmt.Sprintf("%s failed: %v", ue.Op, ue.Err)
	} else {
		msg = err.Error()
	}
	if secret != "" {
		msg = strings.ReplaceAll(msg, secret, "[REDACTED]")
	}
	return msg
}
