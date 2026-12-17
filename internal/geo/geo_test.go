package geo_test

import (
	"context"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tlsenjoyer/proxy-bridge/internal/geo"
)

func TestParseResponseFormats(t *testing.T) {
	cases := []struct {
		name        string
		body        string
		wantIP      string
		wantCountry string
		wantErr     bool
	}{
		{
			name:        "api.country.is format",
			body:        `{"ip":"203.0.113.10","country":"us"}`,
			wantIP:      "203.0.113.10",
			wantCountry: "US",
		},
		{
			name:        "ipinfo.io format",
			body:        `{"ip":"198.51.100.7","city":"Frankfurt","country":"de"}`,
			wantIP:      "198.51.100.7",
			wantCountry: "DE",
		},
		{
			name:        "ip-api format query and countryCode",
			body:        `{"query":"192.0.2.55","countryCode":"nl"}`,
			wantIP:      "192.0.2.55",
			wantCountry: "NL",
		},
		{
			name:        "country_code snake case",
			body:        `{"ip":"192.0.2.99","country_code":"gb"}`,
			wantIP:      "192.0.2.99",
			wantCountry: "GB",
		},
		{
			name:    "missing country",
			body:    `{"ip":"203.0.113.10"}`,
			wantErr: true,
		},
		{
			name:    "empty country",
			body:    `{"ip":"203.0.113.10","country":""}`,
			wantErr: true,
		},
		{
			name:    "invalid country code",
			body:    `{"ip":"203.0.113.10","country":"USA"}`,
			wantErr: true,
		},
		{
			name:    "invalid json",
			body:    `not-json`,
			wantErr: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ip, country, err := geo.ParseResponse([]byte(tc.body))
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected error, got ip=%q country=%q", ip, country)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if ip != tc.wantIP || country != tc.wantCountry {
				t.Fatalf("got (%q, %q), want (%q, %q)", ip, country, tc.wantIP, tc.wantCountry)
			}
		})
	}
}

func TestEvaluateDecisionTable(t *testing.T) {
	cases := []struct {
		name      string
		expected  string
		results   []geo.ServiceResult
		wantAllow bool
	}{
		{
			name:     "both confirm expected country",
			expected: "US",
			results: []geo.ServiceResult{
				{Service: "s1", IP: "1.1.1.1", Country: "US"},
				{Service: "s2", IP: "1.1.1.1", Country: "US"},
			},
			wantAllow: true,
		},
		{
			name:     "first confirms second unavailable",
			expected: "US",
			results: []geo.ServiceResult{
				{Service: "s1", IP: "1.1.1.1", Country: "US"},
				{Service: "s2", Error: "HTTP 503"},
			},
			wantAllow: true,
		},
		{
			name:     "first unavailable second confirms",
			expected: "US",
			results: []geo.ServiceResult{
				{Service: "s1", Error: "timeout"},
				{Service: "s2", IP: "1.1.1.1", Country: "US"},
			},
			wantAllow: true,
		},
		{
			name:     "one reports wrong country second unavailable",
			expected: "US",
			results: []geo.ServiceResult{
				{Service: "s1", IP: "2.2.2.2", Country: "DE"},
				{Service: "s2", Error: "HTTP 500"},
			},
			wantAllow: false,
		},
		{
			name:     "both report wrong country",
			expected: "US",
			results: []geo.ServiceResult{
				{Service: "s1", IP: "2.2.2.2", Country: "DE"},
				{Service: "s2", IP: "2.2.2.2", Country: "DE"},
			},
			wantAllow: false,
		},
		{
			name:     "services disagree (match vs wrong)",
			expected: "US",
			results: []geo.ServiceResult{
				{Service: "s1", IP: "1.1.1.1", Country: "US"},
				{Service: "s2", IP: "1.1.1.1", Country: "DE"},
			},
			wantAllow: false,
		},
		{
			name:     "neither service determined country",
			expected: "US",
			results: []geo.ServiceResult{
				{Service: "s1", Error: "HTTP 502"},
				{Service: "s2", Error: "missing country"},
			},
			wantAllow: false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			d := geo.Evaluate(tc.expected, tc.results)
			if d.Allow != tc.wantAllow {
				t.Fatalf("Allow = %v (reason=%q), want %v", d.Allow, d.Reason, tc.wantAllow)
			}
			if !d.Allow && d.Reason == "" {
				t.Fatalf("expected non-empty block reason")
			}
		})
	}
}

func TestCheckSlotRoutesViaProbeProxyAndRedactsSecrets(t *testing.T) {
	var proxyHits atomic.Int64
	proxySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		proxyHits.Add(1)
		const prefix = "Basic "
		raw := r.Header.Get("Proxy-Authorization")
		decoded, _ := base64.StdEncoding.DecodeString(strings.TrimPrefix(raw, prefix))
		if string(decoded) != "probe-slot-1:super-probe-secret" {
			http.Error(w, "unauthorized", http.StatusProxyAuthRequired)
			return
		}
		resp, err := http.DefaultTransport.RoundTrip(r)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		defer resp.Body.Close()
		w.WriteHeader(resp.StatusCode)
		_, _ = w.Write(func() []byte {
			b := make([]byte, 4096)
			n, _ := resp.Body.Read(b)
			return b[:n]
		}())
	}))
	defer proxySrv.Close()

	geo1 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"ip":"203.0.113.42","country":"us"}`))
	}))
	defer geo1.Close()

	geo2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer geo2.Close()

	proxyAddr := strings.TrimPrefix(proxySrv.URL, "http://")
	dec := geo.CheckSlot(
		context.Background(),
		proxyAddr,
		"probe-slot-1",
		"super-probe-secret",
		"US",
		[]string{geo1.URL + "/json?token=api-secret-tok", geo2.URL},
		2*time.Second,
	)
	if !dec.Allow {
		t.Fatalf("expected Allow=true when 1 confirms and 1 returns 503, got %+v", dec)
	}
	if strings.Contains(dec.Results[0].Service, "api-secret-tok") {
		t.Fatalf("Service field leaked query token: %q", dec.Results[0].Service)
	}
	if dec.ExitIP != "203.0.113.42" {
		t.Fatalf("ExitIP = %q, want 203.0.113.42", dec.ExitIP)
	}
	if proxyHits.Load() != 2 {
		t.Fatalf("proxyHits = %d, want 2", proxyHits.Load())
	}

	// Verify probe error redacts probeSecret even if proxy is unreachable.
	proxySrv.Close()
	failDec := geo.CheckSlot(
		context.Background(),
		proxyAddr,
		"probe-slot-1",
		"super-probe-secret",
		"US",
		[]string{geo1.URL, geo2.URL},
		time.Second,
	)
	if failDec.Allow {
		t.Fatalf("expected Allow=false when proxy is down")
	}
	for _, r := range failDec.Results {
		if strings.Contains(r.Error, "super-probe-secret") {
			t.Fatalf("error leaked probe secret: %q", r.Error)
		}
	}
}

func TestEvaluateAnyNumberOfServices(t *testing.T) {
	r := func(country string) geo.ServiceResult {
		if country == "" {
			return geo.ServiceResult{Error: "timeout"}
		}
		return geo.ServiceResult{IP: "1.1.1.1", Country: country}
	}
	cases := []struct {
		name         string
		results      []geo.ServiceResult
		wantAllow    bool
		wantDisagree bool
	}{
		{"single service confirms", []geo.ServiceResult{r("US")}, true, false},
		{"three confirm", []geo.ServiceResult{r("US"), r("US"), r("US")}, true, false},
		{"three, one unavailable", []geo.ServiceResult{r("US"), r(""), r("US")}, true, false},
		{"three, last one differs", []geo.ServiceResult{r("US"), r("US"), r("DE")}, false, true},
		{"three, first two wrong and equal, last matches", []geo.ServiceResult{r("DE"), r("DE"), r("US")}, false, true},
		{"three, all wrong and equal", []geo.ServiceResult{r("DE"), r("DE"), r("DE")}, false, false},
		{"three, wrong ones disagree", []geo.ServiceResult{r("DE"), r("FR"), r("DE")}, false, true},
		{"three, none determined", []geo.ServiceResult{r(""), r(""), r("")}, false, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			d := geo.Evaluate("US", tc.results)
			if d.Allow != tc.wantAllow {
				t.Fatalf("Allow = %v (reason=%q), want %v", d.Allow, d.Reason, tc.wantAllow)
			}
			if disagree := strings.Contains(d.Reason, "disagree"); disagree != tc.wantDisagree {
				t.Fatalf("reason %q: disagree = %v, want %v", d.Reason, disagree, tc.wantDisagree)
			}
		})
	}
}
