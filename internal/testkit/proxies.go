package testkit

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/pem"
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

// SOCKS5Proxy is a minimal local SOCKS5 TCP CONNECT / UDP ASSOCIATE server with optional RFC 1929 auth and counters.
type SOCKS5Proxy struct {
	Username  string
	Password  string
	EnableUDP bool
	Label     string
	Tracker   *ExitTracker

	ln           net.Listener
	ConnectCount atomic.Int64
	AuthCount    atomic.Int64
	UDPCount     atomic.Int64

	mu     sync.Mutex
	conns  map[net.Conn]struct{}
	wg     sync.WaitGroup
	closed atomic.Bool
}

// StartSOCKS5Proxy starts a SOCKS5 TCP-only server bound strictly to 127.0.0.1 on an ephemeral port.
func StartSOCKS5Proxy(username, password string) (*SOCKS5Proxy, error) {
	return StartSOCKS5ProxyWithUDP(username, password, false)
}

// StartSOCKS5ProxyWithUDP starts a SOCKS5 server bound strictly to 127.0.0.1 with configurable UDP ASSOCIATE support.
func StartSOCKS5ProxyWithUDP(username, password string, enableUDP bool) (*SOCKS5Proxy, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	p := &SOCKS5Proxy{
		Username:  username,
		Password:  password,
		EnableUDP: enableUDP,
		ln:        ln,
		conns:     make(map[net.Conn]struct{}),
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
	p.mu.Lock()
	for c := range p.conns {
		_ = c.Close()
	}
	p.mu.Unlock()
	p.wg.Wait()
	return err
}

func (p *SOCKS5Proxy) trackConn(c net.Conn) {
	p.mu.Lock()
	p.conns[c] = struct{}{}
	p.mu.Unlock()
}

func (p *SOCKS5Proxy) untrackConn(c net.Conn) {
	p.mu.Lock()
	delete(p.conns, c)
	p.mu.Unlock()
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
		p.trackConn(conn)
		p.wg.Add(1)
		go func(c net.Conn) {
			defer p.wg.Done()
			defer p.untrackConn(c)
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
	switch reqHdr[1] {
	case 0x01: // CONNECT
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
		localAddr := upstream.LocalAddr().String()
		p.Tracker.Register(localAddr, p.Label)
		defer func() {
			p.Tracker.Unregister(localAddr)
			_ = upstream.Close()
		}()

		p.ConnectCount.Add(1)
		_ = c.SetDeadline(time.Time{})

		if _, err := c.Write([]byte{0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0}); err != nil {
			return
		}

		relayBidirectional(c, upstream)
	case 0x03: // UDP ASSOCIATE
		if !p.EnableUDP {
			_, _ = c.Write([]byte{0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
			return
		}
		if _, err := readSOCKS5Target(c, reqHdr[3]); err != nil {
			_, _ = c.Write([]byte{0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
			return
		}
		p.handleUDPAssociate(c)
	default:
		_, _ = c.Write([]byte{0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
	}
}

func (p *SOCKS5Proxy) handleUDPAssociate(c net.Conn) {
	relayConn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		_, _ = c.Write([]byte{0x05, 0x01, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	upstreamConn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		_ = relayConn.Close()
		_, _ = c.Write([]byte{0x05, 0x01, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}

	_ = c.SetDeadline(time.Time{})
	bndPort := relayConn.LocalAddr().(*net.UDPAddr).Port
	var reply [10]byte
	reply[0] = 0x05
	reply[1] = 0x00
	reply[2] = 0x00
	reply[3] = 0x01
	copy(reply[4:8], net.IPv4(127, 0, 0, 1).To4())
	binary.BigEndian.PutUint16(reply[8:10], uint16(bndPort))
	if _, err := c.Write(reply[:]); err != nil {
		_ = relayConn.Close()
		_ = upstreamConn.Close()
		return
	}

	var clientMu sync.Mutex
	var clientAddr *net.UDPAddr
	var wg sync.WaitGroup
	wg.Add(2)

	// Client -> Target
	go func() {
		defer wg.Done()
		buf := make([]byte, 64*1024)
		for {
			n, fromAddr, err := relayConn.ReadFromUDP(buf)
			if err != nil {
				return
			}
			dstHostPort, payload, ok := parseSOCKS5UDPPacket(buf[:n])
			if !ok {
				continue
			}
			dstAddr, err := net.ResolveUDPAddr("udp", dstHostPort)
			if err != nil {
				continue
			}
			clientMu.Lock()
			clientAddr = fromAddr
			clientMu.Unlock()

			p.UDPCount.Add(1)
			_, _ = upstreamConn.WriteToUDP(payload, dstAddr)
		}
	}()

	// Target -> Client
	go func() {
		defer wg.Done()
		buf := make([]byte, 64*1024)
		for {
			n, srcAddr, err := upstreamConn.ReadFromUDP(buf)
			if err != nil {
				return
			}
			clientMu.Lock()
			ca := clientAddr
			clientMu.Unlock()
			if ca == nil {
				continue
			}
			wrapped := wrapSOCKS5UDPPacket(srcAddr, buf[:n])
			_, _ = relayConn.WriteToUDP(wrapped, ca)
		}
	}()

	// Association terminates when TCP control connection closes.
	_, _ = io.Copy(io.Discard, c)
	_ = relayConn.Close()
	_ = upstreamConn.Close()
	wg.Wait()
}

func parseSOCKS5UDPPacket(pkt []byte) (dst string, payload []byte, ok bool) {
	if len(pkt) < 4 || pkt[0] != 0x00 || pkt[1] != 0x00 || pkt[2] != 0x00 {
		return "", nil, false
	}
	atyp := pkt[3]
	off := 4
	var host string
	switch atyp {
	case 0x01:
		if len(pkt) < off+4+2 {
			return "", nil, false
		}
		host = net.IP(pkt[off : off+4]).String()
		off += 4
	case 0x03:
		if len(pkt) < off+1 {
			return "", nil, false
		}
		dlen := int(pkt[off])
		off++
		if len(pkt) < off+dlen+2 {
			return "", nil, false
		}
		host = string(pkt[off : off+dlen])
		off += dlen
	case 0x04:
		if len(pkt) < off+16+2 {
			return "", nil, false
		}
		host = net.IP(pkt[off : off+16]).String()
		off += 16
	default:
		return "", nil, false
	}
	port := binary.BigEndian.Uint16(pkt[off : off+2])
	off += 2
	return net.JoinHostPort(host, strconv.Itoa(int(port))), pkt[off:], true
}

func wrapSOCKS5UDPPacket(src *net.UDPAddr, payload []byte) []byte {
	ip4 := src.IP.To4()
	if ip4 != nil {
		out := make([]byte, 10+len(payload))
		out[3] = 0x01
		copy(out[4:8], ip4)
		binary.BigEndian.PutUint16(out[8:10], uint16(src.Port))
		copy(out[10:], payload)
		return out
	}
	ip16 := src.IP.To16()
	out := make([]byte, 22+len(payload))
	out[3] = 0x04
	copy(out[4:20], ip16)
	binary.BigEndian.PutUint16(out[20:22], uint16(src.Port))
	copy(out[22:], payload)
	return out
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
	Label    string
	Tracker  *ExitTracker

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
		cert, err := sharedLoopbackCert()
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
		localAddr := upstream.LocalAddr().String()
		p.Tracker.Register(localAddr, p.Label)
		defer func() {
			p.Tracker.Unregister(localAddr)
			_ = upstream.Close()
		}()
		hj, ok := w.(http.Hijacker)
		if !ok {
			http.Error(w, "hijack unsupported", http.StatusInternalServerError)
			return
		}
		clientConn, bufRW, err := hj.Hijack()
		if err != nil {
			return
		}
		_, _ = clientConn.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n"))
		if bufRW.Reader.Buffered() > 0 {
			_, _ = io.CopyN(upstream, bufRW, int64(bufRW.Reader.Buffered()))
		}
		relayBidirectional(clientConn, upstream)
		_ = clientConn.Close()
		return
	}

	outReq := r.Clone(r.Context())
	outReq.RequestURI = ""
	outReq.Header.Del("Proxy-Authorization")
	outReq.Header.Del("Proxy-Connection")

	tr := &http.Transport{
		DisableKeepAlives: true,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			c, err := (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, network, addr)
			if err != nil {
				return nil, err
			}
			localAddr := c.LocalAddr().String()
			p.Tracker.Register(localAddr, p.Label)
			return &trackedConn{
				Conn: c,
				onClose: func() {
					p.Tracker.Unregister(localAddr)
				},
			}, nil
		},
	}
	defer tr.CloseIdleConnections()

	resp, err := tr.RoundTrip(outReq)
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

type trackedConn struct {
	net.Conn
	once    sync.Once
	onClose func()
}

func (c *trackedConn) Close() error {
	c.once.Do(c.onClose)
	return c.Conn.Close()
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

var (
	loopbackCertOnce sync.Once
	loopbackCert     tls.Certificate
	loopbackCertErr  error
)

// sharedLoopbackCert returns one self-signed 127.0.0.1 certificate shared by every test https proxy,
// so a single PEM (see LoopbackCertPEM) is enough for Mihomo to trust all of them.
func sharedLoopbackCert() (tls.Certificate, error) {
	loopbackCertOnce.Do(func() {
		loopbackCert, loopbackCertErr = generateSelfSignedLoopbackCert()
	})
	return loopbackCert, loopbackCertErr
}

// LoopbackCertPEM returns the PEM encoding of the certificate served by https test proxies.
func LoopbackCertPEM() ([]byte, error) {
	cert, err := sharedLoopbackCert()
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Certificate[0]}), nil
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
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment | x509.KeyUsageCertSign,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		// Self-signed and used as its own trust anchor in tests.
		BasicConstraintsValid: true,
		IsCA:                  true,
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
		DNSNames:              []string{"localhost"},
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

// UDPEchoServer is a local loopback UDP server that counts received packets and echoes "ECHO:<payload>".
type UDPEchoServer struct {
	conn        *net.UDPConn
	PacketCount atomic.Int64
	wg          sync.WaitGroup
}

// StartUDPEchoServer starts a UDP echo server bound strictly to 127.0.0.1:0.
func StartUDPEchoServer() (*UDPEchoServer, error) {
	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		return nil, err
	}
	s := &UDPEchoServer{conn: conn}
	s.wg.Add(1)
	go s.serve()
	return s, nil
}

func (s *UDPEchoServer) Addr() string {
	return s.conn.LocalAddr().String()
}

func (s *UDPEchoServer) HostPort() (string, int) {
	addr := s.conn.LocalAddr().(*net.UDPAddr)
	return addr.IP.String(), addr.Port
}

func (s *UDPEchoServer) Close() error {
	err := s.conn.Close()
	s.wg.Wait()
	return err
}

func (s *UDPEchoServer) serve() {
	defer s.wg.Done()
	buf := make([]byte, 64*1024)
	for {
		n, addr, err := s.conn.ReadFromUDP(buf)
		if err != nil {
			return
		}
		s.PacketCount.Add(1)
		reply := append([]byte("ECHO:"), buf[:n]...)
		_, _ = s.conn.WriteToUDP(reply, addr)
	}
}

// UDPEchoThroughSOCKS5 performs a SOCKS5 no-auth UDP ASSOCIATE against proxyAddr,
// sends payload to targetHost:targetPort, and returns the unwrapped response datagram.
func UDPEchoThroughSOCKS5(proxyAddr, targetHost string, targetPort int, payload []byte, timeout time.Duration) ([]byte, error) {
	if timeout <= 0 {
		timeout = 3 * time.Second
	}
	c, err := net.DialTimeout("tcp", proxyAddr, timeout)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(timeout))

	if _, err := c.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		return nil, err
	}
	var sel [2]byte
	if _, err := io.ReadFull(c, sel[:]); err != nil {
		return nil, err
	}
	if sel[0] != 0x05 || sel[1] != 0x00 {
		return nil, fmt.Errorf("socks5 auth rejected: method=%d", sel[1])
	}

	// Send UDP ASSOCIATE for 0.0.0.0:0
	req := []byte{0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0}
	if _, err := c.Write(req); err != nil {
		return nil, err
	}
	var respHdr [4]byte
	if _, err := io.ReadFull(c, respHdr[:]); err != nil {
		return nil, err
	}
	if respHdr[1] != 0x00 {
		return nil, fmt.Errorf("socks5 udp associate failed: rep=%d", respHdr[1])
	}
	bndAddr, err := readSOCKS5Target(c, respHdr[3])
	if err != nil {
		return nil, err
	}
	relayUDPAddr, err := net.ResolveUDPAddr("udp", bndAddr)
	if err != nil {
		return nil, err
	}

	udpConn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		return nil, err
	}
	defer udpConn.Close()
	_ = udpConn.SetDeadline(time.Now().Add(timeout))

	var dstPkt []byte
	dstPkt = append(dstPkt, 0x00, 0x00, 0x00)
	if ip := net.ParseIP(targetHost).To4(); ip != nil {
		dstPkt = append(dstPkt, 0x01)
		dstPkt = append(dstPkt, ip...)
	} else {
		dstPkt = append(dstPkt, 0x03, byte(len(targetHost)))
		dstPkt = append(dstPkt, targetHost...)
	}
	dstPkt = binary.BigEndian.AppendUint16(dstPkt, uint16(targetPort))
	dstPkt = append(dstPkt, payload...)

	if _, err := udpConn.WriteToUDP(dstPkt, relayUDPAddr); err != nil {
		return nil, err
	}

	buf := make([]byte, 64*1024)
	n, _, err := udpConn.ReadFromUDP(buf)
	if err != nil {
		return nil, err
	}
	_, unwrapped, ok := parseSOCKS5UDPPacket(buf[:n])
	if !ok {
		return nil, errors.New("invalid SOCKS5 UDP response packet")
	}
	return unwrapped, nil
}
