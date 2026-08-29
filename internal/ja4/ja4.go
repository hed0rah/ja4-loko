// Package ja4 implements the JA4+ suite of network fingerprints (FoxIO).
//
// This file implements JA4, the TLS-client fingerprint, computed from a raw
// ClientHello for maximum fidelity. Spec:
//
//	https://github.com/FoxIO-LLC/ja4/blob/main/technical_details/JA4.md
//
// JA4 form:  <a>_<b>_<c>
//
//	a = <proto><tlsver><sni><cipher_count><ext_count><alpn>   e.g. t13d1516h2
//	b = sha256(sorted non-GREASE ciphers)[:12]
//	c = sha256(sorted non-GREASE exts \_ sigalgs-in-order)[:12]
package ja4

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sort"
	"strings"
)

// JA4 computes the JA4 TLS client fingerprint over TCP. proto is "t" for TCP or
// "q" for QUIC; callers that only serve TLS-over-TCP pass "t".
func JA4(ch *ClientHello, proto string) string {
	return fmt.Sprintf("%s_%s_%s", ja4a(ch, proto), ja4b(ch), ja4c(ch))
}

// JA4R returns the raw (un-hashed) JA4, matching FoxIO's JA4_r: the JA4_a prefix
// followed by the sorted cipher list, the sorted extension list (excluding SNI and
// ALPN), and the signature algorithms in wire order, each as comma-joined hex. This
// is the human-readable form that shows exactly what the two SHA-256 hashes cover.
func JA4R(ch *ClientHello, proto string) string {
	ciphers := strings.Join(hexList(sortU16(filterGREASE(ch.CipherSuites))), ",")

	var exts []uint16
	for _, e := range ch.Extensions {
		if isGREASE(e) || e == extServerName || e == extALPN {
			continue
		}
		exts = append(exts, e)
	}
	extStr := strings.Join(hexList(sortU16(exts)), ",")
	sigStr := strings.Join(hexList(filterGREASE(ch.SignatureSchemes)), ",")

	return ja4a(ch, proto) + "_" + ciphers + "_" + extStr + "_" + sigStr
}

func ja4a(ch *ClientHello, proto string) string {
	sni := "i"
	if ch.SNIPresent {
		sni = "d"
	}
	return fmt.Sprintf("%s%s%s%s%s%s",
		proto,
		tlsVersionString(selectVersion(ch)),
		sni,
		count2(countNonGREASE(ch.CipherSuites)),
		count2(countNonGREASE(ch.Extensions)),
		alpnMarker(ch.ALPNProtocols),
	)
}

func ja4b(ch *ClientHello) string {
	ciphers := filterGREASE(ch.CipherSuites)
	if len(ciphers) == 0 {
		return "000000000000"
	}
	return hash12(strings.Join(hexList(sortU16(ciphers)), ","))
}

func ja4c(ch *ClientHello) string {
	// Extensions in JA4_c exclude SNI (0x0000) and ALPN (0x0010) even though those
	// are counted in JA4_a. GREASE is stripped. The remainder is sorted.
	var exts []uint16
	for _, e := range ch.Extensions {
		if isGREASE(e) || e == extServerName || e == extALPN {
			continue
		}
		exts = append(exts, e)
	}
	extStr := strings.Join(hexList(sortU16(exts)), ",")

	// Signature algorithms are appended after "_" in wire order (NOT sorted), GREASE
	// stripped. If absent, no underscore and no sig segment is added.
	sigs := filterGREASE(ch.SignatureSchemes)
	if len(sigs) > 0 {
		extStr += "_" + strings.Join(hexList(sigs), ",")
	}
	if extStr == "" {
		return "000000000000"
	}
	return hash12(extStr)
}

// selectVersion returns the negotiated-intent TLS version: the max non-GREASE value
// from supported_versions, falling back to legacy_version when that extension is
// absent (TLS 1.2 and below).
func selectVersion(ch *ClientHello) uint16 {
	var max uint16
	for _, v := range ch.SupportedVersions {
		if isGREASE(v) {
			continue
		}
		if v > max {
			max = v
		}
	}
	if max != 0 {
		return max
	}
	return ch.LegacyVersion
}

func tlsVersionString(v uint16) string {
	switch v {
	case 0x0304:
		return "13"
	case 0x0303:
		return "12"
	case 0x0302:
		return "11"
	case 0x0301:
		return "10"
	case 0x0300:
		return "s3"
	case 0x0002:
		return "s2"
	default:
		return "00"
	}
}

// alpnMarker returns the first and last character of the first ALPN value. Per spec,
// if either character is non-alphanumeric the first/last chars of the hex encoding
// of the raw value are used instead. "00" when no ALPN was offered.
func alpnMarker(protos []string) string {
	if len(protos) == 0 || protos[0] == "" {
		return "00"
	}
	p := protos[0]
	first, last := p[0], p[len(p)-1]
	if isAlnum(first) && isAlnum(last) {
		return string([]byte{first, last})
	}
	h := hex.EncodeToString([]byte(p))
	return string([]byte{h[0], h[len(h)-1]})
}

func isAlnum(b byte) bool {
	return (b >= '0' && b <= '9') || (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z')
}

func countNonGREASE(vs []uint16) int {
	return len(filterGREASE(vs))
}

func filterGREASE(vs []uint16) []uint16 {
	out := make([]uint16, 0, len(vs))
	for _, v := range vs {
		if !isGREASE(v) {
			out = append(out, v)
		}
	}
	return out
}

func sortU16(vs []uint16) []uint16 {
	out := append([]uint16(nil), vs...)
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}

func hexList(vs []uint16) []string {
	out := make([]string, len(vs))
	for i, v := range vs {
		out[i] = fmt.Sprintf("%04x", v)
	}
	return out
}

// count2 renders a count as a 2-digit decimal, capped at 99 per spec.
func count2(n int) string {
	if n > 99 {
		n = 99
	}
	return fmt.Sprintf("%02d", n)
}

func hash12(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])[:12]
}
