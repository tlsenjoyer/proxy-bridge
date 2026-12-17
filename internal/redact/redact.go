package redact

import (
	"errors"
	"io"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"sync"
)

const Placeholder = "[REDACTED]"

var (
	urlUserInfoRe  = regexp.MustCompile(`([A-Za-z][A-Za-z0-9+.-]*://)([^/\s:@"'` + "`" + `]+):([^@\s"'` + "`" + `]+)@`)
	schemelessAtRe = regexp.MustCompile(`([A-Za-z0-9._-]+):([^@\s/"'` + "`" + `]+)@((?:\[[0-9a-fA-F:]+\]|[A-Za-z0-9._-]+):\d+)`)
	hostPortAuthRe = regexp.MustCompile(`((?:socks5|http|https)://(?:\[[^\]]+\]|[^/\s:@"'` + "`" + `]+):\d+):([^:\s"'` + "`" + `]+):([^\s"'` + "`" + `]+)`)
	bearerTokenRe  = regexp.MustCompile(`(?i)(Bearer\s+)[A-Za-z0-9._~+/=-]+`)
	jsonSecretKVRe = regexp.MustCompile(`(?i)("?(?:password|secret|token)"?\s*:\s*")([^"]+)(")`)
)

var commonWords = map[string]struct{}{
	"user": {}, "pass": {}, "password": {}, "secret": {}, "token": {},
	"admin": {}, "root": {}, "test": {}, "http": {}, "https": {},
	"socks5": {}, "true": {}, "false": {}, "none": {}, "open": {},
	"port": {}, "slot": {}, "bridge": {}, "exit_proxy": {}, "proxy": {},
	"country": {}, "status": {}, "sub": {}, "url": {}, "localhost": {},
}

// Redactor scrubs sensitive credentials, subscription URLs, and bearer tokens from logs, CLI output, and errors.
type Redactor struct {
	mu       sync.RWMutex
	seen     map[string]struct{}
	literals []string
	replacer *strings.Replacer
}

// New creates a Redactor initialized with any literal secrets provided.
func New(secrets ...string) *Redactor {
	r := &Redactor{
		seen: make(map[string]struct{}),
	}
	r.AddSecret(secrets...)
	return r
}

// AddSecret registers exact high-entropy secrets (controller secret, probe secret, API bearer tokens).
func (r *Redactor) AddSecret(secrets ...string) {
	if r == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	changed := false
	for _, s := range secrets {
		if r.addLocked(s) {
			changed = true
		}
	}
	if changed {
		r.rebuildLocked()
	}
}

// AddCredential registers a login, password, or token while avoiding false-positive corruption of short common words.
func (r *Redactor) AddCredential(creds ...string) {
	if r == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	changed := false
	for _, c := range creds {
		trimmed := strings.TrimSpace(c)
		if len(trimmed) < 3 {
			continue
		}
		if _, skip := commonWords[strings.ToLower(trimmed)]; skip {
			continue
		}
		if r.addLocked(trimmed) {
			changed = true
		}
	}
	if changed {
		r.rebuildLocked()
	}
}

// AddURL registers a sensitive URL (such as subscription.url) plus its userinfo, path, and query components.
func (r *Redactor) AddURL(rawURL string) {
	if r == nil {
		return
	}
	trimmed := strings.TrimSpace(rawURL)
	if trimmed == "" {
		return
	}

	r.mu.Lock()
	defer r.mu.Unlock()

	changed := r.addLocked(trimmed)
	if u, err := url.Parse(trimmed); err == nil {
		if u.User != nil {
			if user := u.User.Username(); len(user) >= 3 && !isCommonWord(user) {
				if r.addLocked(user) {
					changed = true
				}
			}
			if pw, ok := u.User.Password(); ok && len(pw) >= 3 && !isCommonWord(pw) {
				if r.addLocked(pw) {
					changed = true
				}
			}
		}
		reqURI := u.RequestURI()
		if reqURI != "" && reqURI != "/" {
			if u.Host != "" && r.addLocked(u.Host+reqURI) {
				changed = true
			}
			if r.addLocked(reqURI) {
				changed = true
			}
		}
		if u.Path != "" && u.Path != "/" {
			if r.addLocked(u.Path) {
				changed = true
			}
			seg := strings.TrimPrefix(u.Path, "/")
			if len(seg) >= 5 && !isCommonWord(seg) && r.addLocked(seg) {
				changed = true
			}
		}
		if u.RawQuery != "" {
			if r.addLocked(u.RawQuery) {
				changed = true
			}
			for _, vals := range u.Query() {
				for _, v := range vals {
					if len(v) >= 4 && !isCommonWord(v) && r.addLocked(v) {
						changed = true
					}
				}
			}
		}
		if u.Fragment != "" && len(u.Fragment) >= 4 && !isCommonWord(u.Fragment) {
			if r.addLocked(u.Fragment) {
				changed = true
			}
		}
	}
	if changed {
		r.rebuildLocked()
	}
}

// AddExitProxy extracts and registers credentials and full raw strings from a proxy string.
func (r *Redactor) AddExitProxy(raw string) {
	if r == nil {
		return
	}
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return
	}

	r.mu.Lock()
	defer r.mu.Unlock()
	changed := false

	rest := trimmed
	if idx := strings.Index(trimmed, "://"); idx >= 0 {
		rest = trimmed[idx+3:]
	}

	hasCreds := false
	if at := strings.LastIndex(rest, "@"); at >= 0 {
		hasCreds = true
		authPart := rest[:at]
		if colon := strings.Index(authPart, ":"); colon >= 0 {
			user := authPart[:colon]
			pass := authPart[colon+1:]
			if len(user) >= 3 && !isCommonWord(user) && r.addLocked(user) {
				changed = true
			}
			if len(pass) >= 3 && !isCommonWord(pass) && r.addLocked(pass) {
				changed = true
			}
		}
	} else {
		// Check host:port:login:pass (ignoring IPv6 brackets)
		afterHost := rest
		if strings.HasPrefix(rest, "[") {
			if end := strings.Index(rest, "]"); end >= 0 {
				afterHost = rest[end+1:]
				afterHost = strings.TrimPrefix(afterHost, ":")
				parts := strings.SplitN(afterHost, ":", 3)
				if len(parts) == 3 {
					hasCreds = true
					if len(parts[1]) >= 3 && !isCommonWord(parts[1]) && r.addLocked(parts[1]) {
						changed = true
					}
					if len(parts[2]) >= 3 && !isCommonWord(parts[2]) && r.addLocked(parts[2]) {
						changed = true
					}
				}
			}
		} else {
			parts := strings.SplitN(rest, ":", 4)
			if len(parts) == 4 {
				hasCreds = true
				if len(parts[2]) >= 3 && !isCommonWord(parts[2]) && r.addLocked(parts[2]) {
					changed = true
				}
				if len(parts[3]) >= 3 && !isCommonWord(parts[3]) && r.addLocked(parts[3]) {
					changed = true
				}
			}
		}
	}

	if hasCreds && r.addLocked(trimmed) {
		changed = true
	}
	if changed {
		r.rebuildLocked()
	}
}

// AddFromRawYAML performs best-effort extraction of subscription URLs and proxy credentials
// from raw YAML bytes so even malformed configs do not leak secrets in parse errors.
func (r *Redactor) AddFromRawYAML(data []byte) {
	if r == nil || len(data) == 0 {
		return
	}
	for _, line := range strings.Split(string(data), "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		trimmed = strings.TrimPrefix(trimmed, "- ")
		key, val, ok := strings.Cut(trimmed, ":")
		if !ok {
			continue
		}
		key = strings.ToLower(strings.TrimSpace(key))
		val = unquoteYAMLValue(val)
		if val == "" {
			continue
		}
		switch key {
		case "url":
			r.AddURL(val)
		case "exit_proxy":
			r.AddExitProxy(val)
		case "username", "password", "secret", "token", "uuid", "psk":
			r.AddCredential(val)
		}
	}
}

// String scrubs all known secrets and credential/token patterns from s.
func (r *Redactor) String(s string) string {
	if s == "" {
		return s
	}
	out := urlUserInfoRe.ReplaceAllString(s, "${1}"+Placeholder+":"+Placeholder+"@")
	out = schemelessAtRe.ReplaceAllString(out, Placeholder+":"+Placeholder+"@${3}")
	out = hostPortAuthRe.ReplaceAllString(out, "${1}:"+Placeholder+":"+Placeholder)
	out = bearerTokenRe.ReplaceAllString(out, "${1}"+Placeholder)
	out = jsonSecretKVRe.ReplaceAllString(out, "${1}"+Placeholder+"${3}")

	if r == nil {
		return out
	}
	r.mu.RLock()
	repl := r.replacer
	r.mu.RUnlock()
	if repl != nil {
		out = repl.Replace(out)
	}
	return out
}

// Error returns an error whose message has been scrubbed of all known secrets.
func (r *Redactor) Error(err error) error {
	if err == nil {
		return nil
	}
	return errors.New(r.String(err.Error()))
}

func (r *Redactor) addLocked(s string) bool {
	if s == "" || s == Placeholder {
		return false
	}
	if _, exists := r.seen[s]; exists {
		return false
	}
	r.seen[s] = struct{}{}
	r.literals = append(r.literals, s)
	return true
}

func (r *Redactor) rebuildLocked() {
	sort.Slice(r.literals, func(i, j int) bool {
		if len(r.literals[i]) != len(r.literals[j]) {
			return len(r.literals[i]) > len(r.literals[j])
		}
		return r.literals[i] < r.literals[j]
	})
	pairs := make([]string, 0, len(r.literals)*2)
	for _, lit := range r.literals {
		pairs = append(pairs, lit, Placeholder)
	}
	r.replacer = strings.NewReplacer(pairs...)
}

func isCommonWord(s string) bool {
	_, ok := commonWords[strings.ToLower(s)]
	return ok
}

func unquoteYAMLValue(raw string) string {
	s := strings.TrimSpace(raw)
	if len(s) >= 2 {
		if (s[0] == '"' && s[len(s)-1] == '"') || (s[0] == '\'' && s[len(s)-1] == '\'') {
			return s[1 : len(s)-1]
		}
	}
	if idx := strings.Index(s, " #"); idx >= 0 {
		s = strings.TrimSpace(s[:idx])
	}
	return s
}

// Writer wraps an io.Writer so every write is scrubbed by Redactor.
type Writer struct {
	mu       sync.Mutex
	dst      io.Writer
	redactor *Redactor
}

// NewWriter creates a redacting io.Writer wrapping dst.
func NewWriter(dst io.Writer, r *Redactor) *Writer {
	return &Writer{
		dst:      dst,
		redactor: r,
	}
}

func (w *Writer) Write(p []byte) (int, error) {
	if w == nil || w.dst == nil {
		return len(p), nil
	}
	redacted := w.redactor.String(string(p))
	w.mu.Lock()
	defer w.mu.Unlock()
	if _, err := io.WriteString(w.dst, redacted); err != nil {
		return 0, err
	}
	return len(p), nil
}
