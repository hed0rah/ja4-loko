package ja4

import (
	"bufio"
	"encoding/hex"
	"os"
	"strings"
	"testing"
)

// TestQUICInitial decrypts real QUIC v1 Initial packets (from the FoxIO pcaps),
// recovers the ClientHello, and computes JA4 with proto "q". It cross-checks the
// recovered cipher list against tshark's independent dissection of the same packets:
// quic-tls-handshake carries ciphers 1301,1302,1303.
func TestQUICInitial(t *testing.T) {
	f, err := os.Open("testdata/quic-initials.tsv")
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 1<<16), 1<<16)
	seen := 0
	for sc.Scan() {
		cols := strings.Split(sc.Text(), "\t")
		if len(cols) != 2 {
			continue
		}
		name, recHex := cols[0], cols[1]
		raw, err := hex.DecodeString(recHex)
		if err != nil {
			t.Fatalf("%s: hex: %v", name, err)
		}
		ch, err := ParseQUICInitial(raw)
		if err != nil {
			t.Fatalf("%s: parse: %v", name, err)
		}
		ja4q := JA4(ch, "q")
		t.Logf("%s -> %s", name, ja4q)
		// byte-exact vs FoxIO's published wireshark ground truth for these pcaps
		const want = "q13d0310h3_55b375c5d22e_cd85d2d88918"
		if ja4q != want {
			t.Errorf("%s: got %s want %s", name, ja4q, want)
		}
		// cross-check: the recovered ClientHello must carry the TLS 1.3 ciphers that
		// tshark also dissects from these Initials (1301,1302,1303).
		raw13 := JA4R(ch, "q")
		for _, c := range []string{"1301", "1302", "1303"} {
			if !strings.Contains(raw13, c) {
				t.Errorf("%s: recovered ClientHello missing cipher %s (raw=%s)", name, c, raw13)
			}
		}
		seen++
	}
	if seen == 0 {
		t.Fatal("no QUIC vectors tested")
	}
}

// TestQUICMalformed feeds crafted and truncated packets and requires a clean error,
// never a panic (adversarial-review findings: a length < pn-length slice-bounds
// crash, and truncated inputs).
func TestQUICMalformed(t *testing.T) {
	// long header, v1, dcid=8, scid=0, token_len=0, length=0, then padding so the
	// header-protection sample check is reached. Must error, not panic.
	pkt := []byte{0xc3, 0, 0, 0, 1, 8, 1, 2, 3, 4, 5, 6, 7, 8, 0, 0, 0}
	pkt = append(pkt, make([]byte, 24)...)
	if _, err := ParseQUICInitial(pkt); err == nil {
		t.Error("length=0 packet should error")
	}

	// every truncation of a real Initial must be handled without panicking
	f, err := os.Open("testdata/quic-initials.tsv")
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 1<<16), 1<<16)
	sc.Scan()
	raw, _ := hex.DecodeString(strings.Split(sc.Text(), "\t")[1])
	for i := 0; i <= len(raw); i++ {
		func() {
			defer func() {
				if r := recover(); r != nil {
					t.Fatalf("panic at truncation %d: %v", i, r)
				}
			}()
			_, _ = ParseQUICInitial(raw[:i])
		}()
	}
}
