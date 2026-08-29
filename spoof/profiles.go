// Package spoof is the beginnings of a JA4+ spoofing toolkit for research and
// testing. It emits controlled fingerprints and verifies them against a ja4-loko
// server.
//
// Spoofability differs sharply by layer, and that gradient is the whole point:
//
//	JA4H (HTTP)  - fully controllable from userspace: method, header order/casing,
//	               cookies and Accept-Language are all attacker-chosen. Implemented
//	               here today, no external dependencies.
//	JA4  (TLS)   - requires forging the ClientHello (cipher/extension/curve/sigalg
//	               sets). Go's crypto/tls emits one fixed fingerprint, so real TLS
//	               mimicry needs uTLS. See tls_stub.go.
//	JA4T (TCP)   - requires forging SYN options; the kernel owns those. Approachable
//	               only via raw sockets or an eBPF tc/egress rewriter. See tcp/.
package spoof

import "github.com/hed0rah/ja4-loko/internal/ja4"

// Profile is a target HTTP client shape to imitate at the JA4H layer.
type Profile struct {
	Name    string
	Method  string
	Version string
	Headers []ja4.Header // in the exact wire order the target emits
	Cookies string       // raw Cookie header value, "" for none
	Referer string       // Referer value, "" for none
}

// Request materialises the profile into the ordered HTTPRequest that JA4H hashes.
// Cookie and Referer are appended in the positions real clients place them (after
// the standard headers) so header-order-sensitive JA4H_b stays realistic.
func (p Profile) Request() *ja4.HTTPRequest {
	hs := append([]ja4.Header(nil), p.Headers...)
	if p.Referer != "" {
		hs = append(hs, ja4.Header{Name: "Referer", Value: p.Referer})
	}
	if p.Cookies != "" {
		hs = append(hs, ja4.Header{Name: "Cookie", Value: p.Cookies})
	}
	return &ja4.HTTPRequest{Method: p.Method, Version: p.Version, Headers: hs}
}

// PredictedJA4H is the fingerprint this profile should produce, computed locally.
func (p Profile) PredictedJA4H() string { return ja4.JA4H(p.Request()) }

// h is a concise constructor for an ordered header.
func h(name, value string) ja4.Header { return ja4.Header{Name: name, Value: value} }

// Profiles is a small starter set of recognisable HTTP client shapes. The Host
// value is left blank and filled with the target authority at send time.
var Profiles = map[string]Profile{
	"chrome": {
		Name:    "chrome",
		Method:  "GET",
		Version: "1.1",
		Headers: []ja4.Header{
			h("Host", ""),
			h("Connection", "keep-alive"),
			h("sec-ch-ua", `"Chromium";v="120"`),
			h("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"),
			h("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8"),
			h("Accept-Encoding", "gzip, deflate, br"),
			h("Accept-Language", "en-US,en;q=0.9"),
		},
	},
	"curl": {
		Name:    "curl",
		Method:  "GET",
		Version: "1.1",
		Headers: []ja4.Header{
			h("Host", ""),
			h("User-Agent", "curl/8.5.0"),
			h("Accept", "*/*"),
		},
	},
	"firefox": {
		Name:    "firefox",
		Method:  "GET",
		Version: "1.1",
		Headers: []ja4.Header{
			h("Host", ""),
			h("User-Agent", "Mozilla/5.0 (X11; Linux x86_64; rv:121.0) Gecko/20100101 Firefox/121.0"),
			h("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8"),
			h("Accept-Language", "en-US,en;q=0.5"),
			h("Accept-Encoding", "gzip, deflate, br"),
			h("Connection", "keep-alive"),
		},
	},
}
