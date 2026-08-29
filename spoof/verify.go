package spoof

import (
	"bufio"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"strings"
	"time"

	"github.com/hed0rah/ja4-loko/internal/ja4"
)

// Observed is the subset of the ja4-loko /json response the verifier checks.
type Observed struct {
	JA4  string `json:"ja4"`
	JA4H string `json:"ja4h"`
	JA4T string `json:"ja4t"`
}

// VerifyJA4H sends a request built from profile p to a ja4-loko server at addr
// (host:port), then reads back the server's /json fingerprint and reports what it
// intended vs what the server actually observed. It writes the crafted request head
// on the raw TLS stream so header order is preserved exactly (net/http would
// reorder it). The TLS layer here is stock crypto/tls, so JA4 reflects Go, not the
// profile: that gap is the point, and closing it is uTLS's job.
func VerifyJA4H(addr string, p Profile, authority string) (intended string, obs Observed, err error) {
	intended = p.PredictedJA4H()

	conn, err := tls.Dial("tcp", addr, &tls.Config{
		InsecureSkipVerify: true, // self-signed research cert
		NextProtos:         []string{"http/1.1"},
	})
	if err != nil {
		return intended, obs, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))

	req := p.Request()
	if authority == "" {
		authority, _, _ = net.SplitHostPort(addr)
	}
	if _, err := io.WriteString(conn, buildRequestHead(req, "/json", authority)); err != nil {
		return intended, obs, err
	}

	br := bufio.NewReader(conn)
	body, err := readHTTPBody(br)
	if err != nil {
		return intended, obs, err
	}
	if err := json.Unmarshal(body, &obs); err != nil {
		return intended, obs, fmt.Errorf("decode server json: %w", err)
	}
	return intended, obs, nil
}

// buildRequestHead serialises an ordered request. The Host header value is filled
// from authority if the profile left it blank.
func buildRequestHead(req *ja4.HTTPRequest, target, authority string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "%s %s HTTP/%s\r\n", req.Method, target, req.Version)
	for _, h := range req.Headers {
		val := h.Value
		if strings.EqualFold(h.Name, "host") && val == "" {
			val = authority
		}
		fmt.Fprintf(&b, "%s: %s\r\n", h.Name, val)
	}
	b.WriteString("\r\n")
	return b.String()
}

func readHTTPBody(br *bufio.Reader) ([]byte, error) {
	// skip status line + headers
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			return nil, err
		}
		if strings.TrimRight(line, "\r\n") == "" {
			break
		}
	}
	return io.ReadAll(br)
}
