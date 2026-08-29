package ja4

import (
	"fmt"
	"regexp"
	"strings"
)

// Segment is one labeled piece of a decoded fingerprint.
type Segment struct {
	Label string
	Value string
	Desc  string
	Kind  string // enum | flag | hash | struct (for display/coloring)
}

// Decoded is a fingerprint broken into its meaningful segments.
type Decoded struct {
	Type     string // JA4, JA4S, JA4H, JA4T, JA4L, JA4X, JA4SSH
	Raw      string
	Segments []Segment
}

var (
	reHash12 = regexp.MustCompile(`^[0-9a-f]{12}$`)
	reHex4   = regexp.MustCompile(`^[0-9a-f]{4}$`)
	reSSH    = regexp.MustCompile(`^c\d+s\d+$`)
	reDigits = regexp.MustCompile(`^\d+$`)
	reOpts   = regexp.MustCompile(`^\d+(-\d+)*$`)
	// JA4H_a: method(2 letters) version(2) cookie(c/n) referer(r/n) count(2) lang(4)
	reJA4Ha = regexp.MustCompile(`^[a-z]{2}[0-9]{2}[cn][rn][0-9]{2}.{4}$`)
)

// Decode identifies a JA4+ fingerprint's type and splits it into segments. It
// recognises JA4, JA4S, JA4H, JA4T/JA4TS, JA4L, JA4X and JA4SSH by structure.
func Decode(fp string) (*Decoded, error) {
	fp = strings.TrimSpace(fp)
	if fp == "" {
		return nil, fmt.Errorf("empty fingerprint")
	}
	parts := strings.Split(fp, "_")

	switch {
	case len(parts) == 3 && allMatch(parts, reSSH):
		return decodeSSH(fp, parts), nil
	case len(parts) >= 4 && reDigits.MatchString(parts[0]) && reOpts.MatchString(parts[1]):
		return decodeT(fp, parts), nil
	case (len(parts) == 3 || len(parts) == 4) && reJA4Ha.MatchString(parts[0]):
		return decodeH(fp, parts), nil
	case len(parts) == 3 && allMatch(parts, reHash12):
		return decodeX(fp, parts), nil
	case len(parts) == 3 && len(parts[0]) == 10 && (parts[0][3] == 'd' || parts[0][3] == 'i'):
		return decodeJA4(fp, parts), nil
	case len(parts) == 3 && len(parts[0]) == 7 && reHex4.MatchString(parts[1]):
		return decodeS(fp, parts), nil
	case len(parts) == 2 && reDigits.MatchString(parts[0]) && reDigits.MatchString(parts[1]):
		return decodeL(fp, parts), nil
	}
	return nil, fmt.Errorf("unrecognised JA4+ fingerprint shape: %q", fp)
}

func decodeJA4(fp string, p []string) *Decoded {
	a := p[0]
	return &Decoded{Type: "JA4", Raw: fp, Segments: []Segment{
		{"protocol", a[0:1], protoDesc(a[0:1]), "enum"},
		{"tls version", a[1:3], "TLS " + tlsVerName(a[1:3]) + " (highest offered)", "enum"},
		{"sni", a[3:4], sniDesc(a[3:4]), "flag"},
		{"cipher count", a[4:6], "number of cipher suites, GREASE excluded", "enum"},
		{"extension count", a[6:8], "number of extensions, incl. SNI+ALPN, GREASE excluded", "enum"},
		{"alpn", a[8:10], "first+last char of the first ALPN value (00 = none)", "enum"},
		{"cipher hash", p[1], "sha256[:12] of the sorted cipher list", "hash"},
		{"extension hash", p[2], "sha256[:12] of sorted extensions + signature algorithms", "hash"},
	}}
}

func decodeS(fp string, p []string) *Decoded {
	a := p[0]
	return &Decoded{Type: "JA4S", Raw: fp, Segments: []Segment{
		{"protocol", a[0:1], protoDesc(a[0:1]), "enum"},
		{"tls version", a[1:3], "TLS " + tlsVerName(a[1:3]) + " (server-chosen)", "enum"},
		{"extension count", a[3:5], "number of ServerHello extensions", "enum"},
		{"alpn", a[5:7], "server-selected ALPN, first+last char (00 = none)", "enum"},
		{"chosen cipher", p[1], "the single cipher suite the server selected", "enum"},
		{"extension hash", p[2], "sha256[:12] of the ServerHello extension list, in order", "hash"},
	}}
}

func decodeH(fp string, p []string) *Decoded {
	a := p[0]
	segs := []Segment{
		{"method", a[0:2], "HTTP method, first two chars lowercased", "enum"},
		{"version", a[2:4], "HTTP version (11=1.1, 20=h2, 30=h3)", "enum"},
		{"cookie", a[4:5], ynDesc(a[4:5], 'c', "Cookie header present", "no Cookie"), "flag"},
		{"referer", a[5:6], ynDesc(a[5:6], 'r', "Referer header present", "no Referer"), "flag"},
		{"header count", a[6:8], "number of headers, excluding Cookie and Referer", "enum"},
		{"accept-language", a[8:12], "first 4 chars of the first Accept-Language (0000 = none)", "enum"},
		{"header hash", p[1], "sha256[:12] of header names in order (excl. Cookie/Referer)", "hash"},
	}
	// The modern JA4H is a_b_c_d (header, cookie-names, cookie-values); an older
	// abbreviated form is a_b_c. Label the trailing hashes for whichever is present.
	if len(p) == 4 {
		segs = append(segs,
			Segment{"cookie-name hash", p[2], "sha256[:12] of sorted cookie names (0*12 = none)", "hash"},
			Segment{"cookie-value hash", p[3], "sha256[:12] of sorted cookie name=value pairs", "hash"},
		)
	} else {
		segs = append(segs, Segment{"cookie hash", p[2], "sha256[:12] of the cookie fields", "hash"})
	}
	return &Decoded{Type: "JA4H", Raw: fp, Segments: segs}
}

func decodeT(fp string, p []string) *Decoded {
	typ := "JA4T"
	if len(p) > 4 {
		typ = "JA4TS" // server-side variant carries extra retransmit fields
	}
	segs := []Segment{
		{"window", p[0], "TCP window size from the SYN", "enum"},
		{"options", p[1], "TCP option kinds in order (2=MSS 4=SACK 8=TS 1=NOP 3=wscale 0=EOL)", "enum"},
		{"mss", p[2], "MSS option value", "enum"},
		{"window scale", p[3], "window-scale shift", "enum"},
	}
	for i := 4; i < len(p); i++ {
		segs = append(segs, Segment{"retransmit", p[i], "SYN-ACK retransmission interval (JA4TS)", "enum"})
	}
	return &Decoded{Type: typ, Raw: fp, Segments: segs}
}

func decodeX(fp string, p []string) *Decoded {
	return &Decoded{Type: "JA4X", Raw: fp, Segments: []Segment{
		{"issuer hash", p[0], "sha256[:12] of the cert issuer RDNs (0*12 = absent)", "hash"},
		{"subject hash", p[1], "sha256[:12] of the cert subject RDNs", "hash"},
		{"extension hash", p[2], "sha256[:12] of the cert extension OIDs, in order", "hash"},
	}}
}

func decodeSSH(fp string, p []string) *Decoded {
	return &Decoded{Type: "JA4SSH", Raw: fp, Segments: []Segment{
		{"length modes", p[0], "mode client/server payload length over a 200-packet window", "enum"},
		{"packet counts", p[1], "client/server packet counts in the window", "enum"},
		{"ack counts", p[2], "client/server bare-ACK counts (server-heavy = reverse shell)", "enum"},
	}}
}

func decodeL(fp string, p []string) *Decoded {
	return &Decoded{Type: "JA4L", Raw: fp, Segments: []Segment{
		{"latency", p[0], "one-way latency estimate in microseconds", "enum"},
		{"ttl", p[1], ttlDesc(p[1]), "enum"},
	}}
}

// --- helpers ---

func allMatch(parts []string, re *regexp.Regexp) bool {
	for _, p := range parts {
		if !re.MatchString(p) {
			return false
		}
	}
	return true
}

func protoDesc(s string) string {
	switch s {
	case "t":
		return "TCP"
	case "q":
		return "QUIC"
	case "d":
		return "DTLS"
	}
	return "unknown transport"
}

func tlsVerName(s string) string {
	switch s {
	case "13":
		return "1.3"
	case "12":
		return "1.2"
	case "11":
		return "1.1"
	case "10":
		return "1.0"
	case "s3":
		return "SSL 3.0"
	}
	return "?"
}

func sniDesc(s string) string {
	if s == "d" {
		return "SNI present (connecting to a domain)"
	}
	return "no SNI (connecting to an IP)"
}

func ynDesc(s string, yes byte, ifYes, ifNo string) string {
	if len(s) == 1 && s[0] == yes {
		return ifYes
	}
	return ifNo
}

func ttlDesc(s string) string {
	switch s {
	case "64":
		return "observed IP TTL (64 = Linux/macOS initial)"
	case "128":
		return "observed IP TTL (128 = Windows initial)"
	case "255":
		return "observed IP TTL (255 = network gear initial)"
	}
	return "observed IP TTL (initial 64/128/255 minus hops)"
}
