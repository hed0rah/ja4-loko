package ja4

import (
	"sort"
	"strings"
)

// Header is a single HTTP request header in wire order. Name is the raw header
// name as sent (case preserved); JA4H matching is case-insensitive on the special
// headers but hashes names as sent.
type Header struct {
	Name  string
	Value string
}

// HTTPRequest is the minimal ordered view of an HTTP/1.x request that JA4H needs.
// It is deliberately independent of net/http, whose header map loses wire order.
type HTTPRequest struct {
	Method  string
	Version string // e.g. "1.1", "1.0", "2"
	Headers []Header
}

// JA4H computes the JA4H HTTP-client fingerprint.
//
//	https://github.com/FoxIO-LLC/ja4/blob/main/technical_details/JA4H.md
//
// Form: <a>_<b>_<c>_<d>
//
//	a = <method(2)><ver(2)><cookie c/n><referer r/n><header_count(2)><lang(4)>
//	b = sha256(header names in order, excl. Cookie/Referer)[:12]
//	c = sha256(sorted cookie names)[:12]
//	d = sha256(sorted cookie name=value pairs)[:12]
func JA4H(req *HTTPRequest) string {
	return ja4hA(req) + "_" + ja4hB(req) + "_" + ja4hC(req) + "_" + ja4hD(req)
}

func ja4hA(req *HTTPRequest) string {
	method := strings.ToLower(req.Method)
	if len(method) >= 2 {
		method = method[:2]
	} else {
		method = (method + "00")[:2]
	}

	cookie := "n"
	referer := "n"
	count := 0
	lang := "0000"
	for _, h := range req.Headers {
		if isPseudoHeader(h.Name) {
			continue // HTTP/2 pseudo-headers (:method, :path, ...) are excluded
		}
		switch strings.ToLower(h.Name) {
		case "cookie":
			cookie = "c"
		case "referer":
			referer = "r"
		default:
			count++
		}
		if strings.ToLower(h.Name) == "accept-language" && lang == "0000" {
			lang = langMarker(h.Value)
		}
	}

	return method + httpVersion(req.Version) + cookie + referer + count2(count) + lang
}

// isPseudoHeader reports whether a header name is an HTTP/2 pseudo-header (:method,
// :path, :scheme, :authority). JA4H excludes these from the count and hash.
func isPseudoHeader(name string) bool { return strings.HasPrefix(name, ":") }

func ja4hB(req *HTTPRequest) string {
	var names []string
	for _, h := range req.Headers {
		if isPseudoHeader(h.Name) {
			continue
		}
		switch strings.ToLower(h.Name) {
		case "cookie", "referer":
			continue
		}
		names = append(names, h.Name)
	}
	if len(names) == 0 {
		return "000000000000"
	}
	return hash12(strings.Join(names, ","))
}

func ja4hC(req *HTTPRequest) string {
	cookies := parseCookies(req)
	if len(cookies) == 0 {
		return "000000000000"
	}
	names := make([]string, len(cookies))
	for i, c := range cookies {
		names[i] = c.name
	}
	sort.Strings(names)
	return hash12(strings.Join(names, ","))
}

func ja4hD(req *HTTPRequest) string {
	cookies := parseCookies(req)
	if len(cookies) == 0 {
		return "000000000000"
	}
	sort.Slice(cookies, func(i, j int) bool { return cookies[i].name < cookies[j].name })
	pairs := make([]string, len(cookies))
	for i, c := range cookies {
		pairs[i] = c.name + "=" + c.value
	}
	return hash12(strings.Join(pairs, ","))
}

type cookie struct{ name, value string }

func parseCookies(req *HTTPRequest) []cookie {
	var out []cookie
	for _, h := range req.Headers {
		if strings.ToLower(h.Name) != "cookie" {
			continue
		}
		for _, part := range strings.Split(h.Value, ";") {
			part = strings.TrimSpace(part)
			if part == "" {
				continue
			}
			name, value, _ := strings.Cut(part, "=")
			out = append(out, cookie{strings.TrimSpace(name), strings.TrimSpace(value)})
		}
	}
	return out
}

// langMarker returns the first 4 alphanumeric characters of an Accept-Language
// value, lowercased (e.g. "en-US,en;q=0.9" -> "enus"), right-padded with 0.
func langMarker(v string) string {
	// primary value is the first tag: up to the first comma or the ";q=" weight
	// (e.g. "en;q=0.9" -> "en" -> "en00", matching the FoxIO reference).
	if i := strings.IndexAny(v, ",;"); i >= 0 {
		v = v[:i]
	}
	var b strings.Builder
	for i := 0; i < len(v) && b.Len() < 4; i++ {
		c := v[i]
		if isAlnum(c) {
			if c >= 'A' && c <= 'Z' {
				c += 'a' - 'A'
			}
			b.WriteByte(c)
		}
	}
	s := b.String()
	if s == "" {
		return "0000"
	}
	return (s + "0000")[:4]
}

func httpVersion(v string) string {
	switch {
	case strings.HasPrefix(v, "1.1"):
		return "11"
	case strings.HasPrefix(v, "1.0"):
		return "10"
	case strings.HasPrefix(v, "2"):
		return "20"
	case strings.HasPrefix(v, "3"):
		return "30"
	case strings.HasPrefix(v, "0.9"):
		return "09"
	default:
		return "00"
	}
}
