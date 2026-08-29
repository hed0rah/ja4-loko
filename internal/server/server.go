// Package server implements the ja4-loko fingerprinting web server: it terminates
// TLS, computes the JA4 (TLS) and JA4H (HTTP) fingerprints of every client from
// raw wire data, logs them as JSON lines, and serves an HTML page that echoes the
// visitor's own fingerprints back to them.
package server

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"time"

	"github.com/hed0rah/ja4-loko/internal/intel"
	"github.com/hed0rah/ja4-loko/internal/ja4"
)

// TCPInfo holds the transport-layer JA4+ members a userspace socket cannot see.
type TCPInfo struct {
	JA4T  string // client SYN
	JA4TS string // server SYN-ACK
	JA4L  string // client latency + TTL
	JA4LS string // server latency + TTL
}

// TCPSource supplies TCPInfo for a peer. It is satisfied by the eBPF sensor. A nil
// TCPSource simply means those fields are reported as unavailable.
type TCPSource interface {
	Lookup(peer netip.AddrPort) (TCPInfo, bool)
}

// Result is the full fingerprint record for one connection.
type Result struct {
	Time      time.Time     `json:"time"`
	Peer      string        `json:"peer"`
	SNI       string        `json:"sni,omitempty"`
	JA4       string        `json:"ja4"`
	JA4R      string        `json:"ja4_r"`
	JA4S      string        `json:"ja4s,omitempty"`
	JA4H      string        `json:"ja4h"`
	JA4X      string        `json:"ja4x,omitempty"`
	ALPN      []string      `json:"alpn_offered,omitempty"`
	UserAgent string        `json:"user_agent,omitempty"`
	JA4T      string        `json:"ja4t,omitempty"`
	JA4TS     string        `json:"ja4ts,omitempty"`
	JA4L      string        `json:"ja4l,omitempty"`
	JA4LS     string        `json:"ja4ls,omitempty"`
	Labels    []intel.Match `json:"labels,omitempty"`
}

// Server is a ja4-loko listener.
type Server struct {
	Addr      string
	TCPSource TCPSource // optional eBPF transport-layer source
	Log       *log.Logger
	Catalog   *intel.Catalog // known-fingerprint attribution
	Stats     *Store         // per-JA4 aggregates

	tlsConfig  *tls.Config
	serverJA4X string // our own cert's JA4X (constant), computed once

	// CollectDir, if set, banks each unique client's raw ClientHello to
	// <dir>/<ja4>.bin, a deduplicated corpus of real fingerprints that
	// loko-spoof can later replay. Left as a fake webserver on the internet,
	// this quietly harvests every scanner/bot that touches it.
	CollectDir string

	// Backend, if set, puts the server in reverse-proxy mode: it forwards each
	// request to this URL (e.g. http://127.0.0.1:8080) and injects X-JA4/X-JA4H
	// into the forwarded request, while still fingerprinting at the wire. See
	// proxy.go. ProxyFooter additionally splices a visible JA4 strip into html.
	Backend     string
	ProxyFooter bool

	// Passthrough, if set, puts the server in transparent TLS-passthrough mode:
	// it peeks + fingerprints the ClientHello, then splices the raw TCP stream to
	// this host:port (e.g. 127.0.0.1:443) WITHOUT terminating TLS. The backend
	// keeps its own certs and vhost routing. ProxyProto prepends a PROXY protocol
	// v2 header (real client IP + a JA4 TLV) the backend can read. See passthrough.go.
	Passthrough string
	ProxyProto  bool

	// OnlyHost, if set, scopes fingerprint logging to connections whose TLS SNI
	// equals it (case-insensitive). Other SNIs are still spliced/served, just not
	// logged/collected: lets you watch one of several vhosts behind the server.
	OnlyHost string
}

// inScope reports whether a connection with this SNI is inside the -only scope. It
// gates what gets recorded, never what gets answered: out-of-scope connections are
// served, proxied or spliced exactly as if the flag were absent. A client that sends
// no SNI at all is out of scope whenever -only is set, since there is nothing to
// match it against.
func (s *Server) inScope(sni string) bool {
	return s.OnlyHost == "" || eqFold(sni, s.OnlyHost)
}

// SetPassthrough enables transparent TLS-passthrough against backend (host:port).
func (s *Server) SetPassthrough(backend string, proxyProto bool) {
	s.Passthrough = backend
	s.ProxyProto = proxyProto
}

// SetProxy enables reverse-proxy mode against backend. It forces the ALPN offer to
// http/1.1 only, so every client lands on the h1 request path the proxy handles
// (h2 proxying is a follow-up); direct (non-proxy) mode keeps offering h2.
func (s *Server) SetProxy(backend string, footer bool) {
	s.Backend = backend
	s.ProxyFooter = footer
	s.tlsConfig.NextProtos = []string{"http/1.1"}
}

// New builds a Server with an ephemeral self-signed certificate. Clients will see
// an untrusted-cert warning; that is expected for a fingerprinting endpoint and
// tools (curl -k, browsers with click-through) still complete the handshake, which
// is all we need to observe the ClientHello and the HTTP request.
func New(addr string, src TCPSource, logger *log.Logger) (*Server, error) {
	cert, err := selfSignedCert()
	if err != nil {
		return nil, err
	}
	ja4x := ""
	if leaf, err := x509.ParseCertificate(cert.Certificate[0]); err == nil {
		ja4x = ja4.JA4X(leaf)
	}
	return &Server{
		Addr:       addr,
		TCPSource:  src,
		Log:        logger,
		Catalog:    intel.Builtin(),
		Stats:      NewStore(),
		serverJA4X: ja4x,
		tlsConfig: &tls.Config{
			Certificates: []tls.Certificate{cert},
			MinVersion:   tls.VersionTLS10, // accept old clients for fingerprint variety
			// Advertise h2 and http/1.1. Both request paths are hand-read (h1 line-based,
			// h2 via the frame parser) to preserve header order, which JA4H_b depends on.
			NextProtos: []string{"h2", "http/1.1"},
		},
	}, nil
}

// ListenAndServe binds and serves until the listener errors.
func (s *Server) ListenAndServe() error {
	ln, err := net.Listen("tcp", s.Addr)
	if err != nil {
		return err
	}
	s.Log.Printf("ja4-loko listening on https://%s", s.Addr)
	for {
		conn, err := ln.Accept()
		if err != nil {
			return err
		}
		go s.handle(conn)
	}
}

func (s *Server) handle(raw net.Conn) {
	defer raw.Close()
	// one goroutine per connection: a panic in any parser reachable from untrusted
	// client input must not take down the whole server.
	defer func() {
		if r := recover(); r != nil {
			s.Log.Printf("recovered panic from %s: %v", raw.RemoteAddr(), r)
		}
	}()
	deadline := time.Now().Add(15 * time.Second)

	ch, replay, err := peekClientHello(raw, deadline)
	if err != nil {
		return // client hung up or sent junk before a full ClientHello
	}

	// transparent passthrough: fingerprint the peeked ClientHello, then splice the
	// raw stream to the backend WITHOUT terminating TLS. Never touches the payload.
	if s.Passthrough != "" {
		s.splice(raw, replay, ch)
		return
	}

	tlsConn := tls.Server(replay, s.tlsConfig)
	_ = tlsConn.SetDeadline(deadline)
	if err := tlsConn.Handshake(); err != nil {
		return
	}

	var req *ja4.HTTPRequest
	var target string
	var h2c *h2Conn
	var br *bufio.Reader
	if tlsConn.ConnectionState().NegotiatedProtocol == "h2" {
		req, target, h2c, err = readRequestH2(tlsConn)
	} else {
		// bound the read (head always; the body only when proxying, from the same br)
		br = bufio.NewReader(io.LimitReader(tlsConn, 64<<10))
		req, target, err = readRequest(br)
	}
	if err != nil {
		return
	}

	res := s.assemble(raw.RemoteAddr(), ch, req)
	res.JA4X = s.serverJA4X
	if sh, err := ja4.ParseServerHelloRecord(replay.serverHello()); err == nil {
		res.JA4S = ja4.JA4S(sh, "t")
	}
	// -only scoping, the same rule the passthrough path applies: an out-of-scope
	// vhost is still served or proxied below, it just leaves no record here.
	if s.inScope(ch.ServerName) {
		s.emit(res)
		if s.Stats != nil {
			s.Stats.Record(res)
		}
		if s.CollectDir != "" && saveClientHello(s.CollectDir, res.JA4, replay.clientHelloRaw()) {
			s.Log.Printf("collected new ClientHello: %s", res.JA4)
		}
	}

	// reverse-proxy mode: forward to the backend with the fingerprint injected,
	// instead of serving our own page. h1 only (ALPN was forced), so h2c is nil.
	if s.Backend != "" {
		var reqBody []byte
		if n := contentLength(req); n > 0 && br != nil {
			reqBody, _ = io.ReadAll(io.LimitReader(br, int64(n)))
		}
		s.serveProxied(tlsConn, target, req, res, reqBody)
		return
	}

	body, ctype := s.responseBody(res, target)
	if h2c != nil {
		_ = h2c.respond("200", ctype, body)
		// drain the client's remaining frames so the close is a FIN, not an RST that
		// would make the client discard the response we just sent.
		_ = tlsConn.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
		_, _ = io.Copy(io.Discard, tlsConn)
	} else {
		writeResponseH1(tlsConn, body, ctype)
	}
}

func (s *Server) assemble(remote net.Addr, ch *ja4.ClientHello, req *ja4.HTTPRequest) Result {
	// the SNI value itself is not part of JA4 (only its presence is, via the d/i in
	// JA4_a), but it is what says which vhost the client asked for, so it is logged.
	res := Result{
		Time: time.Now().UTC(),
		Peer: remote.String(),
		SNI:  ch.ServerName,
		JA4:  ja4.JA4(ch, "t"),
		JA4R: ja4.JA4R(ch, "t"),
		JA4H: ja4.JA4H(req),
		ALPN: ch.ALPNProtocols,
	}
	for _, h := range req.Headers {
		if eqFold(h.Name, "user-agent") {
			res.UserAgent = h.Value
		}
	}
	if s.TCPSource != nil {
		if ap, err := netip.ParseAddrPort(remote.String()); err == nil {
			if info, ok := s.TCPSource.Lookup(ap); ok {
				res.JA4T, res.JA4TS = info.JA4T, info.JA4TS
				res.JA4L, res.JA4LS = info.JA4L, info.JA4LS
			}
		}
	}
	if s.Catalog != nil {
		res.Labels = s.Catalog.Lookup(res.JA4, res.JA4H)
	}
	return res
}

func (s *Server) emit(res Result) {
	if b, err := json.Marshal(res); err == nil {
		s.Log.Println(string(b))
	}
	for _, m := range res.Labels {
		s.Log.Printf("ALERT: %s matches known %s (%s) from %s", m.Fingerprint, m.Name, m.Kind, res.Peer)
	}
}

// saveClientHello writes the raw ClientHello record to <dir>/<ja4>.bin the first
// time a given JA4 is seen, building a deduplicated corpus of real fingerprints
// that loko-spoof can replay. Returns true if a new fingerprint was banked.
func saveClientHello(dir, ja4str string, raw []byte) bool {
	if dir == "" || ja4str == "" || len(raw) == 0 {
		return false
	}
	path := filepath.Join(dir, ja4str+".bin")
	if _, err := os.Stat(path); err == nil {
		return false // already have this fingerprint
	}
	return os.WriteFile(path, raw, 0o644) == nil
}

func eqFold(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := 0; i < len(a); i++ {
		ca, cb := a[i], b[i]
		if 'A' <= ca && ca <= 'Z' {
			ca += 'a' - 'A'
		}
		if 'A' <= cb && cb <= 'Z' {
			cb += 'a' - 'A'
		}
		if ca != cb {
			return false
		}
	}
	return true
}

func selfSignedCert() (tls.Certificate, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	tmpl := x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "ja4-loko"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(10 * 365 * 24 * time.Hour),
		DNSNames:     []string{"localhost"},
		IPAddresses:  []net.IP{net.IPv4(127, 0, 0, 1), net.IPv6loopback},
	}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &priv.PublicKey, priv)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}, nil
}

// responseBody builds the response for a target: /json and /stats return JSON, any
// other path returns the HTML fingerprint view. Shared by the h1 and h2 writers.
func (s *Server) responseBody(res Result, target string) (body []byte, ctype string) {
	switch target {
	case "/json":
		b, _ := json.MarshalIndent(res, "", "  ")
		return b, "application/json"
	case "/stats":
		var snap []StatView
		if s.Stats != nil {
			snap = s.Stats.Snapshot()
		}
		b, _ := json.MarshalIndent(snap, "", "  ")
		return b, "application/json"
	default:
		return renderHTML(res), "text/html; charset=utf-8"
	}
}

// writeResponseH1 writes an HTTP/1.1 response. A cookie is set so a reload
// demonstrates the JA4H cookie hashes changing from empty to populated.
func writeResponseH1(w *tls.Conn, body []byte, ctype string) {
	fmt.Fprintf(w, "HTTP/1.1 200 OK\r\n")
	fmt.Fprintf(w, "Content-Type: %s\r\n", ctype)
	fmt.Fprintf(w, "Content-Length: %d\r\n", len(body))
	fmt.Fprintf(w, "Set-Cookie: ja4loko=seen; Max-Age=3600; Path=/\r\n")
	fmt.Fprintf(w, "Connection: close\r\n\r\n")
	w.Write(body)
}
