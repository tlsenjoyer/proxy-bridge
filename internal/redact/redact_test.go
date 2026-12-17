package redact_test

import (
	"bytes"
	"errors"
	"strings"
	"sync"
	"testing"

	"github.com/tlsenjoyer/proxy-bridge/internal/redact"
)

func TestRedactorScrubsURLsCredentialsAndTokens(t *testing.T) {
	r := redact.New()
	r.AddURL("https://subuser:subpass@sub.example.com/api/v1/sub-secret-path?token=tok123#frag")
	r.AddEgress("socks5://egress-user:egress-pass@203.0.113.10:1080")
	r.AddEgress("http://198.51.100.20:8080:eu:ep")
	r.AddSecret("mihomo-ctrl-secret-abcdef123456")
	r.AddSecret("probe-secret-zyxwvu987654")
	r.AddSecret("ctrl-api-bearer-001122334455")

	cases := []struct {
		name      string
		input     string
		forbidden []string
		preserved []string
	}{
		{
			name:      "full subscription URL and sub-parts",
			input:     `Get "https://subuser:subpass@sub.example.com/api/v1/sub-secret-path?token=tok123#frag": dial tcp 127.0.0.1:443: connection refused`,
			forbidden: []string{"subuser", "subpass", "sub-secret-path", "tok123", "frag"},
			preserved: []string{"connection refused", "[REDACTED]"},
		},
		{
			name:      "egress login:pass@host:port and host:port:login:pass",
			input:     `slot-1 failed: socks5://egress-user:egress-pass@203.0.113.10:1080 and http://198.51.100.20:8080:eu:ep`,
			forbidden: []string{"egress-user", "egress-pass", "eu:ep"},
			preserved: []string{"slot-1 failed:", "203.0.113.10:1080", "198.51.100.20:8080", "[REDACTED]"},
		},
		{
			name:      "arbitrary URL userinfo and bearer token regex",
			input:     `proxy https://otheru:otherp@10.0.0.1:3128 header Authorization: Bearer my-random-bearer-token.123`,
			forbidden: []string{"otheru", "otherp", "my-random-bearer-token.123"},
			preserved: []string{"10.0.0.1:3128", "Bearer [REDACTED]"},
		},
		{
			name:      "short 2-char credentials do not corrupt normal words",
			input:     `{"expected_country":"US","reason":"keep checking","url":"http://198.51.100.20:8080:eu:ep"}`,
			forbidden: []string{"eu:ep"},
			preserved: []string{`"expected_country":"US"`, `"keep checking"`},
		},
		{
			name:      "runtime secrets scrubbed",
			input:     `ctrl=mihomo-ctrl-secret-abcdef123456 probe=probe-secret-zyxwvu987654 api=ctrl-api-bearer-001122334455`,
			forbidden: []string{"mihomo-ctrl-secret-abcdef123456", "probe-secret-zyxwvu987654", "ctrl-api-bearer-001122334455"},
			preserved: []string{"ctrl=[REDACTED]", "probe=[REDACTED]", "api=[REDACTED]"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := r.String(tc.input)
			for _, f := range tc.forbidden {
				if strings.Contains(got, f) {
					t.Fatalf("redacted output still contains %q:\ngot: %s", f, got)
				}
			}
			for _, p := range tc.preserved {
				if !strings.Contains(got, p) {
					t.Fatalf("redacted output lost expected %q:\ngot: %s", p, got)
				}
			}
		})
	}
}

func TestRedactorShortSubPathDoesNotCorruptSubscriptionWord(t *testing.T) {
	r := redact.New()
	r.AddURL("http://127.0.0.1:18080/sub")

	in := `subscription fetch failed for http://127.0.0.1:18080/sub: unexpected status 500`
	got := r.String(in)
	if strings.Contains(got, "http://127.0.0.1:18080/sub") {
		t.Fatalf("URL not redacted: %s", got)
	}
	if !strings.Contains(got, "subscription fetch failed") {
		t.Fatalf("word 'subscription' corrupted: %s", got)
	}
}

func TestRedactorFromRawConfigBytesAndError(t *testing.T) {
	raw := []byte(`
subscription:
  url: "https://example.com/secret-sub-token-999"
slots:
  - name: "slot-1"
    port: 21001
    egress: "baduser999:badpass999@127.0.0.1:31001"
    country: "US"
`)
	r := redact.New()
	r.AddFromRawYAML(raw)

	err := errors.New(`parse failed near https://example.com/secret-sub-token-999 and baduser999:badpass999@127.0.0.1:31001`)
	got := r.Error(err).Error()
	for _, f := range []string{"secret-sub-token-999", "baduser999", "badpass999"} {
		if strings.Contains(got, f) {
			t.Fatalf("leaked %q in error: %s", f, got)
		}
	}
}

func TestRedactorWriterAndConcurrency(t *testing.T) {
	r := redact.New()
	r.AddSecret("secret-alpha")

	var buf bytes.Buffer
	w := redact.NewWriter(&buf, r)

	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			r.AddSecret("secret-beta")
			_, _ = w.Write([]byte("line with secret-alpha and secret-beta\n"))
		}(i)
	}
	wg.Wait()

	out := buf.String()
	if strings.Contains(out, "secret-alpha") || strings.Contains(out, "secret-beta") {
		t.Fatalf("writer leaked secret:\n%s", out)
	}
}
