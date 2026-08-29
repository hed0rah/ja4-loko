package spoof

import (
	"bufio"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"sort"
	"time"

	utls "github.com/refraction-networking/utls"
	"golang.org/x/net/http2"
)

// browserHellos maps a profile name to a uTLS ClientHelloID. uTLS forges the whole
// ClientHello (ciphers, extensions, curves, signature algorithms, key shares
// and GREASE) to parrot a specific browser build, which is what actually moves JA4.
var browserHellos = map[string]utls.ClientHelloID{
	"chrome":    utls.HelloChrome_120,
	"chrome-pq": utls.HelloChrome_120_PQ,
	"firefox":   utls.HelloFirefox_Auto,
	"safari":    utls.HelloSafari_16_0,
	"ios":       utls.HelloIOS_Auto,
	"edge":      utls.HelloEdge_Auto,
}

// BrowserProfiles returns the sorted list of TLS profiles that can be forged.
func BrowserProfiles() []string {
	names := make([]string, 0, len(browserHellos))
	for n := range browserHellos {
		names = append(names, n)
	}
	sort.Strings(names)
	return names
}

// SpoofJA4 dials addr with a forged ClientHello parroting the named browser, sends
// an HTTP/1.1 request to /json, and returns the JA4/JA4H the ja4-loko server
// observed. authority becomes the SNI; use a domain (not an IP) to get the authentic
// SNI-present "d" marker that real browsers produce.
func SpoofJA4(addr, browser, authority string) (Observed, error) {
	id, ok := browserHellos[browser]
	if !ok {
		return Observed{}, fmt.Errorf("unknown TLS profile %q", browser)
	}
	if authority == "" {
		authority, _, _ = net.SplitHostPort(addr)
	}

	raw, err := net.DialTimeout("tcp", addr, 10*time.Second)
	if err != nil {
		return Observed{}, err
	}
	defer raw.Close()
	_ = raw.SetDeadline(time.Now().Add(10 * time.Second))

	// Leave Config.NextProtos empty so the parrot's own ALPN extension is used;
	// overriding it would corrupt the fingerprint we are trying to reproduce.
	uconn := utls.UClient(raw, &utls.Config{ServerName: authority, InsecureSkipVerify: true}, id)
	if err := uconn.Handshake(); err != nil {
		return Observed{}, fmt.Errorf("utls handshake: %w", err)
	}
	return fetchJSON(uconn, authority)
}

// StockJA4 dials addr with Go's standard crypto/tls and returns the observed
// fingerprints. It is the control: every stock-library connection has the same JA4,
// which is exactly what makes the forged ones stand out.
func StockJA4(addr, authority string) (Observed, error) {
	if authority == "" {
		authority, _, _ = net.SplitHostPort(addr)
	}
	conn, err := tls.Dial("tcp", addr, &tls.Config{
		ServerName:         authority,
		InsecureSkipVerify: true,
	})
	if err != nil {
		return Observed{}, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	return fetchJSON(conn, authority)
}

// fetchJSON sends GET /json over an established connection, speaking whatever HTTP
// version ALPN negotiated: h2 for the browser parrots (they offer h2 first), or
// HTTP/1.1 for stock / no-ALPN. Speaking h1 into an h2-negotiated pipe is what
// silently EOF'd every browser profile: the TLS spoof completed, the app layer did not.
func fetchJSON(conn net.Conn, authority string) (Observed, error) {
	var body []byte
	var err error
	if negotiatedALPN(conn) == "h2" {
		body, err = fetchJSONh2(conn, authority)
	} else {
		body, err = fetchJSONh1(conn, authority)
	}
	if err != nil {
		return Observed{}, err
	}
	var obs Observed
	if err := json.Unmarshal(body, &obs); err != nil {
		return Observed{}, fmt.Errorf("decode server json: %w", err)
	}
	return obs, nil
}

// negotiatedALPN reads the ALPN result off either a uTLS or a stdlib TLS connection.
func negotiatedALPN(conn net.Conn) string {
	switch c := conn.(type) {
	case *utls.UConn:
		return c.ConnectionState().NegotiatedProtocol
	case *tls.Conn:
		return c.ConnectionState().NegotiatedProtocol
	}
	return ""
}

func fetchJSONh1(conn net.Conn, authority string) ([]byte, error) {
	req := "GET /json HTTP/1.1\r\nHost: " + authority + "\r\nConnection: close\r\n\r\n"
	if _, err := io.WriteString(conn, req); err != nil {
		return nil, err
	}
	return readHTTPBody(bufio.NewReader(conn))
}

// fetchJSONh2 speaks HTTP/2 over the already-established (ALPN h2) connection, so the
// forged ClientHello's authentic "h2" ALPN is honored end to end.
func fetchJSONh2(conn net.Conn, authority string) ([]byte, error) {
	tr := &http2.Transport{}
	cc, err := tr.NewClientConn(conn)
	if err != nil {
		return nil, fmt.Errorf("h2 client conn: %w", err)
	}
	req, err := http.NewRequest(http.MethodGet, "https://"+authority+"/json", nil)
	if err != nil {
		return nil, err
	}
	resp, err := cc.RoundTrip(req)
	if err != nil {
		return nil, fmt.Errorf("h2 roundtrip: %w", err)
	}
	defer resp.Body.Close()
	return io.ReadAll(resp.Body)
}
