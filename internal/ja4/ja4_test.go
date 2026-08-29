package ja4

import (
	"bufio"
	"encoding/hex"
	"os"
	"strings"
	"testing"
)

// TestJA4Vectors validates the TLS-client fingerprint against ground-truth
// ClientHellos extracted from the FoxIO-LLC/ja4 reference pcaps (see
// testdata/clienthellos.tsv). Each line is name<TAB>expected_ja4<TAB>record_hex.
func TestJA4Vectors(t *testing.T) {
	f, err := os.Open("testdata/clienthellos.tsv")
	if err != nil {
		t.Fatalf("open vectors: %v", err)
	}
	defer f.Close()

	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 1<<16), 1<<16)
	for sc.Scan() {
		line := sc.Text()
		if strings.HasPrefix(line, "#") || strings.TrimSpace(line) == "" {
			continue
		}
		cols := strings.Split(line, "\t")
		if len(cols) != 3 {
			t.Fatalf("bad vector line: %q", line)
		}
		name, want, rec := cols[0], cols[1], cols[2]

		raw, err := hex.DecodeString(rec)
		if err != nil {
			t.Fatalf("%s: bad hex: %v", name, err)
		}
		ch, err := ParseRecord(raw)
		if err != nil {
			t.Fatalf("%s: parse: %v", name, err)
		}
		if got := JA4(ch, "t"); got != want {
			t.Errorf("%s:\n  got  %s\n  want %s", name, got, want)
		}
	}
	if err := sc.Err(); err != nil {
		t.Fatalf("scan: %v", err)
	}
}

func TestJA4H(t *testing.T) {
	// Constructed request exercising method/version/cookie/referer/lang and the
	// b/c/d hashes. Values are self-consistent (regression guard), then spot-checked
	// against the JA4H_a construction rules by eye.
	req := &HTTPRequest{
		Method:  "GET",
		Version: "1.1",
		Headers: []Header{
			{"Host", "example.com"},
			{"User-Agent", "curl/8.0"},
			{"Accept-Language", "en-US,en;q=0.9"},
			{"Referer", "https://example.com/"},
			{"Cookie", "b=2; a=1"},
		},
	}
	got := JA4H(req)
	// a: method "ge", ver "11", cookie "c", referer "r", header count = 3
	// (Host, User-Agent, Accept-Language; Cookie+Referer excluded), lang "enus".
	if !strings.HasPrefix(got, "ge11cr03enus_") {
		t.Errorf("JA4H_a prefix wrong: %s", got)
	}
	parts := strings.Split(got, "_")
	if len(parts) != 4 {
		t.Fatalf("JA4H should have 4 parts: %s", got)
	}
	// c hashes sorted cookie names {a,b}; d hashes sorted pairs {a=1,b=2}.
	if parts[2] == "000000000000" || parts[3] == "000000000000" {
		t.Errorf("cookie hashes should be populated: %s", got)
	}
}

// TestJA4T validates the transport-layer assembler against ground-truth values from
// FoxIO's ja4plus-mapping.csv. The option-kind sequence (incl. macOS's trailing
// EOL/padding zeros) is the load-bearing part.
func TestJA4T(t *testing.T) {
	cases := []struct {
		name string
		p    TCPParams
		want string
	}{
		{"windows", TCPParams{64240, []uint8{2, 1, 3, 1, 1, 4}, 1460, 8}, "64240_2-1-3-1-1-4_1460_8"},
		{"ubuntu", TCPParams{65535, []uint8{2, 4, 8, 1, 3}, 1460, 8}, "65535_2-4-8-1-3_1460_8"},
		{"macos", TCPParams{65535, []uint8{2, 1, 3, 1, 1, 8, 4, 0, 0}, 1460, 6}, "65535_2-1-3-1-1-8-4-0-0_1460_6"},
	}
	for _, c := range cases {
		if got := JA4T(c.p); got != c.want {
			t.Errorf("%s: got %s want %s", c.name, got, c.want)
		}
	}
}

// TestJA4HPseudoHeaders checks that HTTP/2 pseudo-headers are excluded from the
// count and the header hash, and that the version renders as 20.
func TestJA4HPseudoHeaders(t *testing.T) {
	req := &HTTPRequest{
		Method:  "GET",
		Version: "2",
		Headers: []Header{
			{":method", "GET"},
			{":path", "/"},
			{":scheme", "https"},
			{":authority", "example.com"},
			{"user-agent", "curl/8"},
			{"accept", "*/*"},
		},
	}
	got := JA4H(req)
	// version 20, no cookie/referer, 2 real headers (user-agent, accept), no lang.
	if !strings.HasPrefix(got, "ge20nn020000_") {
		t.Errorf("JA4H_a = %s, want prefix ge20nn020000_", got)
	}
	// the header hash must equal that of just the two non-pseudo headers
	plain := &HTTPRequest{Method: "GET", Version: "2", Headers: []Header{{"user-agent", "curl/8"}, {"accept", "*/*"}}}
	if JA4H(req) != JA4H(plain) {
		t.Errorf("pseudo-headers changed the hash:\n  %s\n  %s", JA4H(req), JA4H(plain))
	}
}

// TestJA4HAcceptLanguage pins the language marker against the FoxIO reference: the
// primary tag ends at a comma or a ";q=" weight.
func TestJA4HAcceptLanguage(t *testing.T) {
	cases := map[string]string{
		"en-US,en;q=0.9": "enus",
		"en;q=0.9":       "en00",
		"fr-CA":          "frca",
		"":               "0000",
	}
	for in, want := range cases {
		if got := langMarker(in); got != want {
			t.Errorf("langMarker(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestGREASE(t *testing.T) {
	greasey := []uint16{0x0a0a, 0x1a1a, 0x2a2a, 0xdada, 0xfafa}
	for _, v := range greasey {
		if !isGREASE(v) {
			t.Errorf("%#04x should be GREASE", v)
		}
	}
	for _, v := range []uint16{0x1301, 0x0a0b, 0xabab, 0x0000} {
		if isGREASE(v) {
			t.Errorf("%#04x should not be GREASE", v)
		}
	}
}
