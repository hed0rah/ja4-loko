package ja4

import (
	"bufio"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"os"
	"strings"
	"testing"
)

// TestJA4SVector validates JA4S against a ground-truth ServerHello from the FoxIO
// tls-alpn-h2 pcap (Cloudflare server).
func TestJA4SVector(t *testing.T) {
	f, err := os.Open("testdata/serverhellos.tsv")
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 1<<16), 1<<16)
	for sc.Scan() {
		cols := strings.Split(sc.Text(), "\t")
		if len(cols) != 3 {
			continue
		}
		name, want, recHex := cols[0], cols[1], cols[2]
		raw, err := hex.DecodeString(recHex)
		if err != nil {
			t.Fatalf("%s: hex: %v", name, err)
		}
		sh, err := ParseServerHelloRecord(raw)
		if err != nil {
			t.Fatalf("%s: parse: %v", name, err)
		}
		if got := JA4S(sh, "t"); got != want {
			t.Errorf("%s:\n  got  %s\n  want %s", name, got, want)
		}
	}
}

// TestJA4XOID pins the OID encoding and hashing to a published value: a certificate
// whose issuer/subject is CN-only (OID 2.5.4.3) hashes to 7022c563de38, matching
// FoxIO's Async/Quasar/BitRAT issuer/subject value.
func TestJA4XOID(t *testing.T) {
	cn := asn1.ObjectIdentifier{2, 5, 4, 3}
	if got := oidToHex(cn); got != "550403" {
		t.Errorf("oidToHex(CN) = %s, want 550403", got)
	}
	if got := hashOIDs([]asn1.ObjectIdentifier{cn}); got != "7022c563de38" {
		t.Errorf("hashOIDs([CN]) = %s, want 7022c563de38", got)
	}
}

// TestJA4XSelfSigned checks a CN-only self-signed cert yields equal issuer/subject
// hashes both equal to the CN-only value.
func TestJA4XSelfSigned(t *testing.T) {
	cert := &x509.Certificate{
		RawIssuer:  mustRawDN(t, "ja4-loko"),
		RawSubject: mustRawDN(t, "ja4-loko"),
	}
	got := JA4X(cert)
	if !strings.HasPrefix(got, "7022c563de38_7022c563de38_") {
		t.Errorf("JA4X = %s, want issuer/subject 7022c563de38", got)
	}
}

func mustRawDN(t *testing.T, cn string) []byte {
	t.Helper()
	name := pkix.Name{CommonName: cn}
	raw, err := asn1.Marshal(name.ToRDNSequence())
	if err != nil {
		t.Fatal(err)
	}
	return raw
}
