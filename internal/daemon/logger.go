package daemon

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/tlsenjoyer/proxy-bridge/internal/fssec"
	"github.com/tlsenjoyer/proxy-bridge/internal/geo"
	"github.com/tlsenjoyer/proxy-bridge/internal/redact"
)

// SlotLogEvent represents a structured country-gate transition entry in proxy-bridge.log.
type SlotLogEvent struct {
	Time            string              `json:"time"`
	Event           string              `json:"event"`
	Slot            string              `json:"slot,omitempty"`
	ExpectedCountry string              `json:"expected_country,omitempty"`
	Gate            string              `json:"gate,omitempty"`
	EgressIP        string              `json:"egress_ip,omitempty"`
	Reason          string              `json:"reason,omitempty"`
	Services        []geo.ServiceResult `json:"services,omitempty"`
}

// EventLogger writes structured JSONL events to <state_dir>/proxy-bridge.log with owner-only permissions.
type EventLogger struct {
	mu       sync.Mutex
	file     *os.File
	redactor *redact.Redactor
}

// OpenEventLogger opens (or creates) <stateDir>/proxy-bridge.log and enforces owner-only permissions.
func OpenEventLogger(stateDir string, redactor *redact.Redactor) (*EventLogger, error) {
	if err := fssec.EnsureOwnerOnlyDir(stateDir); err != nil {
		return nil, fmt.Errorf("secure state dir: %w", err)
	}
	logPath := filepath.Join(stateDir, "proxy-bridge.log")
	f, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open proxy-bridge.log: %w", err)
	}
	if err := fssec.EnsureOwnerOnlyFile(logPath); err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("secure proxy-bridge.log: %w", err)
	}
	return &EventLogger{file: f, redactor: redactor}, nil
}

// LogSlotEvent writes a single structured JSON line for a slot gate transition or system event.
func (l *EventLogger) LogSlotEvent(ev SlotLogEvent) error {
	if l == nil || l.file == nil {
		return nil
	}
	if ev.Time == "" {
		ev.Time = time.Now().UTC().Format(time.RFC3339Nano)
	}
	if l.redactor != nil {
		ev.Reason = l.redactor.String(ev.Reason)
		ev.Slot = l.redactor.String(ev.Slot)
		ev.EgressIP = l.redactor.String(ev.EgressIP)
		for i := range ev.Services {
			ev.Services[i].Service = l.redactor.String(ev.Services[i].Service)
			ev.Services[i].Error = l.redactor.String(ev.Services[i].Error)
		}
	}
	line, err := json.Marshal(ev)
	if err != nil {
		return fmt.Errorf("marshal log event: %w", err)
	}
	if l.redactor != nil {
		line = []byte(l.redactor.String(string(line)))
	}
	line = append(line, '\n')

	l.mu.Lock()
	defer l.mu.Unlock()
	_, err = l.file.Write(line)
	return err
}

// LogSystemEvent writes a sanitized warning or lifecycle event to proxy-bridge.log.
func (l *EventLogger) LogSystemEvent(event, reason string) error {
	return l.LogSlotEvent(SlotLogEvent{
		Event:  event,
		Reason: reason,
	})
}

// Close closes the underlying log file.
func (l *EventLogger) Close() error {
	if l == nil || l.file == nil {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	err := l.file.Close()
	l.file = nil
	return err
}
