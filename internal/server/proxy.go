package server

import (
	"bytes"
	"crypto/tls"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/hed0rah/ja4-loko/internal/ja4"
)

// Reverse-proxy ("transparent MITM") mode.
//
// When a Backend is configured, ja4-loko stops serving its own page and instead
// forwards each request to the backend (e.g. a local nginx), returns the backend's
// response unchanged EXCEPT for a fingerprint footer spliced into text/html and an
// X-JA4 / X-JA4H header on every response. The connection is still fingerprinted at
// the wire exactly as before, so this turns ja4-loko into a drop-in front end that
// harvests JA4/JA4H (and, with -iface, JA4T/JA4L) for real traffic while the site
// keeps working.
//
// MVP scope (documented, on purpose):
//   - HTTP/1.1 only. Backend mode advertises just http/1.1 in ALPN so every client
//     lands on the h1 path; h2 proxying is a follow-up.
//   - one request per connection (Connection: close), matching the base server.
//   - request bodies are forwarded up to the same 64 KiB head/body limit.
//   - Accept-Encoding is stripped so the backend returns identity-coded HTML we can
//     inject into; responses are returned uncompressed.

// hop-by-hop headers are per-connection and must not be forwarded (RFC 7230 6.1).
var hopByHop = map[string]bool{
	"connection": true, "keep-alive": true, "proxy-authenticate": true,
	"proxy-authorization": true, "te": true, "trailer": true,
	"transfer-encoding": true, "upgrade": true,
}

// proxyClient is the outbound client used for backend requests. Redirects are passed
// through (not followed) and compression is disabled so bodies stay injectable.
var proxyClient = &http.Client{
	Timeout: 20 * time.Second,
	Transport: &http.Transport{
		DisableCompression:    true,
		MaxIdleConnsPerHost:   16,
		ResponseHeaderTimeout: 15 * time.Second,
	},
	CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
}

// serveProxied forwards one request to s.Backend and writes the backend's response
// back to the client over the (already TLS-terminated) connection w, injecting the
// fingerprint footer into text/html and X-JA4* headers onto everything.
func (s *Server) serveProxied(w *tls.Conn, target string, req *ja4.HTTPRequest, res Result, body []byte) {
	method := req.Method
	if method == "" {
		method = "GET"
	}
	url := strings.TrimRight(s.Backend, "/") + target

	var rdr io.Reader
	if len(body) > 0 {
		rdr = bytes.NewReader(body)
	}
	out, err := http.NewRequest(method, url, rdr)
	if err != nil {
		writeProxyError(w, "bad gateway (request build)")
		return
	}
	// forward the client's headers verbatim except hop-by-hop + Accept-Encoding.
	// preserve the client's Host so a name-based vhost on the backend still routes.
	// STRIP any client-supplied X-JA4/X-JA4H: the fingerprint header is only
	// trustworthy if the client cannot forge it, so we drop theirs and add ours.
	for _, h := range req.Headers {
		ln := strings.ToLower(h.Name)
		if hopByHop[ln] || ln == "accept-encoding" || ln == "x-ja4" || ln == "x-ja4h" {
			continue
		}
		if ln == "host" {
			out.Host = h.Value
			continue
		}
		out.Header.Add(h.Name, h.Value)
	}
	// inject the wire-derived fingerprint toward the backend. this is the production
	// pattern: nginx logs it, a WAF routes/blocks on it, the log pipeline filters on
	// it, and the client never sees it (unlike the demo footer / response header).
	out.Header.Set("X-JA4", res.JA4)
	out.Header.Set("X-JA4H", res.JA4H)
	if len(res.Labels) > 0 {
		out.Header.Set("X-JA4-Flagged", res.Labels[0].Name)
	}

	resp, err := proxyClient.Do(out)
	if err != nil {
		writeProxyError(w, "bad gateway (backend unreachable)")
		return
	}
	defer resp.Body.Close()

	rbody, _ := io.ReadAll(io.LimitReader(resp.Body, 16<<20)) // cap 16 MiB
	ctype := resp.Header.Get("Content-Type")
	if s.ProxyFooter && strings.HasPrefix(strings.ToLower(ctype), "text/html") {
		rbody = injectFooter(rbody, res)
	}

	// write status line + passthrough headers (minus hop-by-hop, Content-Length and
	// Content-Encoding which we recompute/drop), plus our fingerprint headers.
	fmt.Fprintf(w, "HTTP/1.1 %d %s\r\n", resp.StatusCode, http.StatusText(resp.StatusCode))
	for k, vs := range resp.Header {
		lk := strings.ToLower(k)
		if hopByHop[lk] || lk == "content-length" || lk == "content-encoding" {
			continue
		}
		for _, v := range vs {
			fmt.Fprintf(w, "%s: %s\r\n", k, v)
		}
	}
	fmt.Fprintf(w, "Content-Length: %d\r\n", len(rbody))
	fmt.Fprintf(w, "Connection: close\r\n\r\n")
	w.Write(rbody)
}

// injectFooter splices a small fixed-position fingerprint strip (and an HTML comment)
// into an HTML document: before </body> if present, else appended. The fingerprint
// values are our own computed [a-z0-9_] strings, so no escaping is required.
func injectFooter(body []byte, res Result) []byte {
	labels := ""
	if len(res.Labels) > 0 {
		labels = ` &middot; <span style="color:#c2603a">FLAGGED</span>`
	}
	strip := `<!-- ja4-loko: JA4=` + res.JA4 + ` JA4H=` + res.JA4H + ` -->` +
		`<div style="position:fixed;left:0;right:0;bottom:0;z-index:2147483647;` +
		`background:#0d0f12;color:#8fd18a;font:12px/1.4 ui-monospace,SFMono-Regular,Menlo,monospace;` +
		`padding:4px 10px;border-top:1px solid #e98c2a;opacity:.93">` +
		`ja4-loko &middot; JA4 <span style="color:#e98c2a">` + res.JA4 + `</span>` +
		` &middot; JA4H ` + res.JA4H + labels + `</div>`

	if i := lastIndexFold(body, "</body>"); i >= 0 {
		out := make([]byte, 0, len(body)+len(strip))
		out = append(out, body[:i]...)
		out = append(out, strip...)
		out = append(out, body[i:]...)
		return out
	}
	return append(body, strip...)
}

func writeProxyError(w *tls.Conn, msg string) {
	fmt.Fprintf(w, "HTTP/1.1 502 Bad Gateway\r\nContent-Type: text/plain\r\n")
	fmt.Fprintf(w, "Content-Length: %d\r\nConnection: close\r\n\r\nja4-loko: %s\n", len(msg)+11, msg)
}

// lastIndexFold is a case-insensitive bytes.LastIndex for an ASCII needle.
func lastIndexFold(hay []byte, needle string) int {
	n := []byte(strings.ToLower(needle))
	lower := bytes.ToLower(hay)
	return bytes.LastIndex(lower, n)
}

// contentLength returns the request's declared body length, or 0.
func contentLength(req *ja4.HTTPRequest) int {
	for _, h := range req.Headers {
		if strings.EqualFold(h.Name, "content-length") {
			if n, err := strconv.Atoi(strings.TrimSpace(h.Value)); err == nil && n > 0 {
				return n
			}
		}
	}
	return 0
}
