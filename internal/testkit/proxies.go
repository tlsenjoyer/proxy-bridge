package testkit

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// SOCKS5Proxy is a minimal local SOCKS5 TCP CONNECT server with optional RFC 1929 auth and counters.
type SOCKS5Proxy struct {
	Username string
	Password string

	ln           net.Listener
	ConnectCount atomic.Int64
	AuthCount    atomic.Int64

	wg     sync.WaitGroup
	closed atomic.Bool
}

// StartSOCKS5Proxy starts a SOCKS5 server bound strictly to 127.0.0.1 on an ephemeral port.
func StartSOCKS5Proxy(username, password string) (*SOCKS5Proxy, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	p := &SOCKS5Proxy{
		Username: username,
		Password: password,
		ln:       ln,
	}
	p.wg.Add(1)
	go p.serve()
	return p, nil
}

func (p *SOCKS5Proxy) Addr() string {
	return p.ln.Addr().String()
}

func (p *SOCKS5Proxy) HostPort() (string, int) {
	addr := p.ln.Addr().(*net.TCPAddr)
	return addr.IP.String(), addr.Port
}

func (p *SOCKS5Proxy) Close() error {
	p.closed.Store(true)
	err := p.ln.Close()
	p.wg.Wait()
	return err
}

func (p *SOCKS5Proxy) serve() {
	defer p.wg.Done()
	for {
		conn, err := p.ln.Accept()
		if err != nil {
			if p.closed.Load() {
				return
			}
			continue
		}
		p.wg.Add(1)
		go func(c net.Conn) {
			defer p.wg.Done()
			p.handleConn(c)
		}(conn)
	}
}

func (p *SOCKS5Proxy) handleConn(c net.Conn) {
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(15 * time.Second))

	var hdr [2]byte
	if _, err := io.ReadFull(c, hdr[:]); err != nil || hdr[0] != 0x05 {
		return
	}
	methods := make([]byte, hdr[1])
	if _, err := io.ReadFull(c, methods); err != nil {
		return
	}

	requireAuth := p.Username != ""
	var chosen byte = 0xFF
	for _, m := range methods {
		if requireAuth && m == 0x02 {
			chosen = 0x02
			break
		}
		if !requireAuth && m == 0x00 {
			chosen = 0x00
			break
		}
	}
	if _, err := c.Write([]byte{0x05, chosen}); err != nil || chosen == 0xFF {
		return
	}

	if chosen == 0x02 {
		if !p.handleUserPassAuth(c) {
			return
		}
		p.AuthCount.Add(1)
	}

	var reqHdr [4]byte
	if _, err := io.ReadFull(c, reqHdr[:]); err != nil || reqHdr[0] != 0x05 {
		return
	}
	if reqHdr[1] != 0x01 { // CONNECT only
		_, _ = c.Write([]byte{0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}

	targetAddr, err := readSOCKS5Target(c, reqHdr[3])
	if err != nil {
		_, _ = c.Write([]byte{0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}

	upstream, err := net.DialTimeout("tcp", targetAddr, 5*time.Second)
	if err != nil {
		_, _ = c.Write([]byte{0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	defer upstream.Close()

	p.ConnectCount.Add(1)
	_ = c.SetDeadline(time.Time{})

	if _, err := c.Write([]byte{0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0}); err != nil {
		return
	}

	relayBidirectional(c, upstream)
}

func (p *SOCKS5Proxy) handleUserPassAuth(c net.Conn) bool {
	var verLen [2]byte
	if _, err := io.ReadFull(c, verLen[:]); err != nil || verLen[0] != 0x01 {
		return false
	}
	user := make([]byte, verLen[1])
	if _, err := io.ReadFull(c, user); err != nil {
		return false
	}
	var passLen [1]byte
	if _, err := io.ReadFull(c, passLen[:]); err != nil {
		return false
	}
	pass := make([]byte, passLen[0])
	if _, err := io.ReadFull(c, pass); err != nil {
		return false
	}

	if string(user) == p.Username && string(pass) == p.Password {
		_, _ = c.Write([]byte{0x01, 0x00})
		return true
	}
	_, _ = c.Write([]byte{0x01, 0x01})
	return false
}

func readSOCKS5Target(r io.Reader, atyp byte) (string, error) {
	var host string
	switch atyp {
	case 0x01:
		var ip [4]byte
		if _, err := io.ReadFull(r, ip[:]); err != nil {
			return "", err
		}
		host = net.IP(ip[:]).String()
	case 0x03:
		var ln [1]byte
		if _, err := io.ReadFull(r, ln[:]); err != nil {
			return "", err
		}
		dom := make([]byte, ln[0])
		if _, err := io.ReadFull(r, dom); err != nil {
			return "", err
		}
		host = string(dom)
	case 0x04:
		var ip [16]byte
		if _, err := io.ReadFull(r, ip[:]); err != nil {
			return "", err
		}
		host = net.IP(ip[:]).String()
	default:
		return "", errors.New("unsupported atyp")
	}

	var portBuf [2]byte
	if _, err := io.ReadFull(r, portBuf[:]); err != nil {
		return "", err
	}
	port := binary.BigEndian.Uint16(portBuf[:])
	return net.JoinHostPort(host, strconv.Itoa(int(port))), nil
}

// HTTPProxy is a minimal local HTTP/HTTPS forward + CONNECT proxy with optional Basic auth and counters.
type HTTPProxy struct {
	Username string
	Password string

	ln           net.Listener
	srv          *http.Server
	RequestCount atomic.Int64
	AuthCount    atomic.Int64
}

// StartHTTPProxy starts an HTTP (or HTTPS if useTLS=true) proxy bound strictly to 127.0.0.1.
func StartHTTPProxy(username, password string, useTLS bool) (*HTTPProxy, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	if useTLS {
		cert, err := generateSelfSignedLoopbackCert()
		if err != nil {
			_ = ln.Close()
			return nil, err
		}
		ln = tls.NewListener(ln, &tls.Config{
			Certificates: []tls.Certificate{cert},
		})
	}

	p := &HTTPProxy{
		Username: username,
		Password: password,
		ln:       ln,
	}
	p.srv = &http.Server{
		Handler:           http.HandlerFunc(p.serveHTTP),
		ReadHeaderTimeout: 10 * time.Second,
	}
	go func() {
		_ = p.srv.Serve(ln)
	}()
	return p, nil
}

func (p *HTTPProxy) Addr() string {
	return p.ln.Addr().String()
}

func (p *HTTPProxy) HostPort() (string, int) {
	addr := p.ln.Addr().(*net.TCPAddr)
	return addr.IP.String(), addr.Port
}

func (p *HTTPProxy) Close() error {
	return p.srv.Close()
}

func (p *HTTPProxy) checkAuth(r *http.Request) bool {
	if p.Username == "" {
		return true
	}
	raw := r.Header.Get("Proxy-Authorization")
	const prefix = "Basic "
	if !strings.HasPrefix(raw, prefix) {
		return false
	}
	decoded, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(raw, prefix))
	if err != nil {
		return false
	}
	parts := strings.SplitN(string(decoded), ":", 2)
	if len(parts) != 2 {
		return false
	}
	if parts[0] == p.Username && parts[1] == p.Password {
		p.AuthCount.Add(1)
		return true
	}
	return false
}

func (p *HTTPProxy) serveHTTP(w http.ResponseWriter, r *http.Request) {
	if !p.checkAuth(r) {
		w.Header().Set("Proxy-Authenticate", `Basic realm="proxy-bridge-test"`)
		http.Error(w, "proxy authentication required", http.StatusProxyAuthRequired)
		return
	}

	p.RequestCount.Add(1)

	if r.Method == http.MethodConnect {
		upstream, err := net.DialTimeout("tcp", r.Host, 5*time.Second)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		hj, ok := w.(http.Hijacker)
		if !ok {
			_ = upstream.Close()
			http.Error(w, "hijack unsupported", http.StatusInternalServerError)
			return
		}
		clientConn, bufRW, err := hj.Hijack()
		if err != nil {
			_ = upstream.Close()
			return
		}
		_, _ = clientConn.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n"))
		if bufRW.Reader.Buffered() > 0 {
			_, _ = io.CopyN(upstream, bufRW, int64(bufRW.Reader.Buffered()))
		}
		relayBidirectional(clientConn, upstream)
		_ = clientConn.Close()
		_ = upstream.Close()
		return
	}

	outReq := r.Clone(r.Context())
	outReq.RequestURI = ""
	outReq.Header.Del("Proxy-Authorization")
	outReq.Header.Del("Proxy-Connection")

	resp, err := http.DefaultTransport.RoundTrip(outReq)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()

	for k, vals := range resp.Header {
		for _, v := range vals {
			w.Header().Add(k, v)
		}
	}
	w.WriteHeader(resp.StatusCode)
	_, _ = io.Copy(w, resp.Body)
}

func relayBidirectional(a, b net.Conn) {
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, _ = io.Copy(b, a)
		if tc, ok := b.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}()
	go func() {
		defer wg.Done()
		_, _ = io.Copy(a, b)
		if tc, ok := a.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}()
	wg.Wait()
}

func generateSelfSignedLoopbackCert() (tls.Certificate, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		DNSNames:     []string{"localhost"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  key,
	}, nil
}

// DialThroughSOCKS5 performs a minimal client-side SOCKS5 no-auth TCP CONNECT (for verifying slot SOCKS5 support).
func DialThroughSOCKS5(proxyAddr, targetHost string, targetPort int) (net.Conn, error) {
	c, err := net.DialTimeout("tcp", proxyAddr, 5*time.Second)
	if err != nil {
		return nil, err
	}
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))

	if _, err := c.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		_ = c.Close()
		return nil, err
	}
	var sel [2]byte
	if _, err := io.ReadFull(c, sel[:]); err != nil {
		_ = c.Close()
		return nil, err
	}
	if sel[0] != 0x05 || sel[1] != 0x00 {
		_ = c.Close()
		return nil, fmt.Errorf("socks5 auth rejected: method=%d", sel[1])
	}

	req := make([]byte, 0, 7+len(targetHost))
	req = append(req, 0x05, 0x01, 0x00)
	if ip := net.ParseIP(targetHost).To4(); ip != nil {
		req = append(req, 0x01)
		req = append(req, ip...)
	} else {
		req = append(req, 0x03, byte(len(targetHost)))
		req = append(req, targetHost...)
	}
	req = binary.BigEndian.AppendUint16(req, uint16(targetPort))

	if _, err := c.Write(req); err != nil {
		_ = c.Close()
		return nil, err
	}

	var respHdr [4]byte
	if _, err := io.ReadFull(c, respHdr[:]); err != nil {
		_ = c.Close()
		return nil, err
	}
	if respHdr[1] != 0x00 {
		_ = c.Close()
		return nil, fmt.Errorf("socks5 connect failed: rep=%d", respHdr[1])
	}
	if _, err := readSOCKS5Target(c, respHdr[3]); err != nil {
		_ = c.Close()
		return nil, err
	}
	_ = c.SetDeadline(time.Time{})
	return c, nil
}
