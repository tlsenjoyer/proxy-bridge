package testkit

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"time"
)

// EgressTracker maps active outbound TCP local addresses (ip:port) from test proxies to egress labels.
type EgressTracker struct {
	mu     sync.RWMutex
	labels map[string]string
}

// NewEgressTracker creates an EgressTracker for distinguishing local test egress proxies in GeoServer.
func NewEgressTracker() *EgressTracker {
	return &EgressTracker{
		labels: make(map[string]string),
	}
}

func (t *EgressTracker) Register(localAddr, label string) {
	if t == nil || localAddr == "" || label == "" {
		return
	}
	t.mu.Lock()
	t.labels[localAddr] = label
	t.mu.Unlock()
}

func (t *EgressTracker) Unregister(localAddr string) {
	if t == nil || localAddr == "" {
		return
	}
	t.mu.Lock()
	delete(t.labels, localAddr)
	t.mu.Unlock()
}

func (t *EgressTracker) Lookup(remoteAddr string) string {
	if t == nil || remoteAddr == "" {
		return ""
	}
	t.mu.RLock()
	label := t.labels[remoteAddr]
	t.mu.RUnlock()
	return label
}

// GeoRule defines how GeoServer responds for a given egress label (or default "").
type GeoRule struct {
	StatusCode int
	IP         string
	Country    string
	RawBody    string
	Delay      time.Duration
}

// GeoServer is a controllable local geolocation HTTP server for E2E tests.
type GeoServer struct {
	srv          *httptest.Server
	tracker      *EgressTracker
	RequestCount atomic.Int64

	mu      sync.Mutex
	rules   map[string]GeoRule
	holdCh  chan struct{}
	waiting atomic.Int64
}

// StartGeoServer starts a controllable geo HTTP server initialized with a default rule.
func StartGeoServer(defaultRule GeoRule) *GeoServer {
	return StartGeoServerWithTracker(defaultRule, nil)
}

// StartGeoServerWithTracker starts a controllable geo HTTP server that resolves egress labels via tracker.
func StartGeoServerWithTracker(defaultRule GeoRule, tracker *EgressTracker) *GeoServer {
	g := &GeoServer{
		tracker: tracker,
		rules: map[string]GeoRule{
			"": defaultRule,
		},
	}
	g.srv = httptest.NewServer(http.HandlerFunc(g.handle))
	return g
}

func (g *GeoServer) URL() string {
	return g.srv.URL
}

func (g *GeoServer) Close() {
	g.ReleaseHold()
	g.srv.Close()
}

// SetDefault updates the fallback response rule used when no egress label matches.
func (g *GeoServer) SetDefault(rule GeoRule) {
	g.SetForLabel("", rule)
}

// SetForLabel sets the response rule for requests originating from a proxy labeled with label.
func (g *GeoServer) SetForLabel(label string, rule GeoRule) {
	g.mu.Lock()
	g.rules[label] = rule
	g.mu.Unlock()
}

// Hold causes incoming requests to block until ReleaseHold is called (or request context cancels).
func (g *GeoServer) Hold() {
	g.mu.Lock()
	if g.holdCh == nil {
		g.holdCh = make(chan struct{})
	}
	g.mu.Unlock()
}

// ReleaseHold unblocks all held requests and disables holding for future requests.
func (g *GeoServer) ReleaseHold() {
	g.mu.Lock()
	ch := g.holdCh
	g.holdCh = nil
	g.mu.Unlock()
	if ch != nil {
		close(ch)
	}
}

// WaitingCount returns how many requests are currently blocked in Hold.
func (g *GeoServer) WaitingCount() int64 {
	return g.waiting.Load()
}

func (g *GeoServer) handle(w http.ResponseWriter, r *http.Request) {
	g.RequestCount.Add(1)

	label := g.tracker.Lookup(r.RemoteAddr)

	g.mu.Lock()
	holdCh := g.holdCh
	rule, ok := g.rules[label]
	if !ok {
		rule = g.rules[""]
	}
	g.mu.Unlock()

	if holdCh != nil {
		g.waiting.Add(1)
		select {
		case <-holdCh:
		case <-r.Context().Done():
			g.waiting.Add(-1)
			return
		}
		g.waiting.Add(-1)
	}

	if rule.Delay > 0 {
		select {
		case <-time.After(rule.Delay):
		case <-r.Context().Done():
			return
		}
	}

	code := rule.StatusCode
	if code == 0 {
		code = http.StatusOK
	}
	if code != http.StatusOK {
		w.WriteHeader(code)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	if rule.RawBody != "" {
		_, _ = w.Write([]byte(rule.RawBody))
		return
	}
	_ = json.NewEncoder(w).Encode(map[string]string{
		"ip":      rule.IP,
		"country": rule.Country,
	})
}
