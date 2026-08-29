package spoof

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"time"

	utls "github.com/refraction-networking/utls"
	"golang.org/x/net/http2"
)

// replayHandshake dials target and completes a TLS handshake that byte-faithfully
// replays a captured raw ClientHello (a full TLS record, as banked by ja4-loko's
// `-collect` corpus). Whatever fingerprint ja4-loko has seen, it can now wear: no
// pre-baked uTLS browser profile required. Returns the live uTLS connection.
func replayHandshake(target, rawFile, authority string) (*utls.UConn, string, error) {
	raw, err := os.ReadFile(rawFile)
	if err != nil {
		return nil, authority, err
	}
	if authority == "" {
		authority, _, _ = net.SplitHostPort(target)
	}
	f := &utls.Fingerprinter{AllowBluntMimicry: true}
	spec, err := f.FingerprintClientHello(raw)
	if err != nil {
		return nil, authority, fmt.Errorf("fingerprint captured hello: %w", err)
	}
	dropUnsupportedPQ(spec) // PQ curves uTLS can't key-gen/negotiate; JA4 is unaffected

	conn, err := net.DialTimeout("tcp", target, 10*time.Second)
	if err != nil {
		return nil, authority, err
	}
	_ = conn.SetDeadline(time.Now().Add(15 * time.Second))
	uconn := utls.UClient(conn, &utls.Config{ServerName: authority, InsecureSkipVerify: true}, utls.HelloCustom)
	if err := uconn.ApplyPreset(spec); err != nil {
		conn.Close()
		return nil, authority, fmt.Errorf("apply preset: %w", err)
	}
	if err := uconn.Handshake(); err != nil {
		conn.Close()
		return nil, authority, fmt.Errorf("utls handshake: %w", err)
	}
	return uconn, authority, nil
}

// ReplayRaw replays a captured hello against a ja4-loko server and returns the JA4/JA4H
// it observed (self-test / verification path).
func ReplayRaw(target, rawFile, authority string) (Observed, error) {
	uconn, authority, err := replayHandshake(target, rawFile, authority)
	if err != nil {
		return Observed{}, err
	}
	defer uconn.Close()
	return fetchJSON(uconn, authority)
}

// ReplayRawGet replays a captured hello against ANY https target and does a plain
// GET <path>, returning the HTTP status line and a few CDN-relevant response headers.
// This is the "wear the fingerprint at a real domain" path, e.g. testing whether a
// JA4-based mitigation fires. Set ua to control the User-Agent (e.g. a log canary).
func ReplayRawGet(target, rawFile, authority, path, ua string) (status string, headers map[string]string, err error) {
	if path == "" {
		path = "/"
	}
	uconn, authority, err := replayHandshake(target, rawFile, authority)
	if err != nil {
		return "", nil, err
	}
	defer uconn.Close()

	want := []string{"server", "x-akamai-cache-status", "akamai-grn", "cf-ray", "content-type", "content-length"}

	if negotiatedALPN(uconn) == "h2" {
		tr := &http2.Transport{}
		cc, err := tr.NewClientConn(uconn)
		if err != nil {
			return "", nil, fmt.Errorf("h2 client conn: %w", err)
		}
		req, err := http.NewRequest(http.MethodGet, "https://"+authority+path, nil)
		if err != nil {
			return "", nil, err
		}
		if ua != "" {
			req.Header.Set("User-Agent", ua)
		}
		resp, err := cc.RoundTrip(req)
		if err != nil {
			return "", nil, fmt.Errorf("h2 roundtrip: %w", err)
		}
		defer resp.Body.Close()
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
		return resp.Status, pickHeaders(resp.Header, want), nil
	}

	// HTTP/1.1
	reqline := "GET " + path + " HTTP/1.1\r\nHost: " + authority + "\r\n"
	if ua != "" {
		reqline += "User-Agent: " + ua + "\r\n"
	}
	reqline += "Connection: close\r\n\r\n"
	if _, err := io.WriteString(uconn, reqline); err != nil {
		return "", nil, err
	}
	resp, err := http.ReadResponse(bufio.NewReader(uconn), nil)
	if err != nil {
		return "", nil, err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
	return resp.Status, pickHeaders(resp.Header, want), nil
}

func pickHeaders(h http.Header, keys []string) map[string]string {
	m := make(map[string]string, len(keys))
	for _, k := range keys {
		if v := h.Get(k); v != "" {
			m[k] = v
		}
	}
	return m
}

// dropUnsupportedPQ removes post-quantum curves this uTLS build can neither key-gen nor
// negotiate (e.g. X25519MLKEM768, CurveID 4588) from BOTH the key_share and
// supported_groups extensions. Both extensions stay present, so the JA4 is unchanged
// (JA4 hashes extension IDs + sigalgs, never key_share or supported_groups values), and
// the handshake completes over a classical curve (X25519) both sides support.
func dropUnsupportedPQ(spec *utls.ClientHelloSpec) {
	pq := map[utls.CurveID]bool{
		utls.CurveID(4588):  true, // X25519MLKEM768
		utls.CurveID(25497): true, // X25519Kyber768Draft00
	}
	for _, ext := range spec.Extensions {
		switch e := ext.(type) {
		case *utls.KeyShareExtension:
			kept := e.KeyShares[:0]
			for _, k := range e.KeyShares {
				if !pq[k.Group] {
					kept = append(kept, k)
				}
			}
			e.KeyShares = kept
		case *utls.SupportedCurvesExtension:
			kept := e.Curves[:0]
			for _, c := range e.Curves {
				if !pq[c] {
					kept = append(kept, c)
				}
			}
			e.Curves = kept
		}
	}
}
