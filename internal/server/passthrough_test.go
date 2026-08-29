package server

import (
	"bytes"
	"encoding/binary"
	"net"
	"testing"
)

func TestProxyV2Header(t *testing.T) {
	src := &net.TCPAddr{IP: net.IPv4(203, 0, 113, 7), Port: 51000}
	dst := &net.TCPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 443}
	h := proxyV2Header(src, dst, "t13d1516h2_8daaf6152771_x")
	if h == nil {
		t.Fatal("nil header for v4/v4")
	}
	sig := []byte{0x0D, 0x0A, 0x0D, 0x0A, 0x00, 0x0D, 0x0A, 0x51, 0x55, 0x49, 0x54, 0x0A}
	if !bytes.Equal(h[:12], sig) {
		t.Fatalf("bad PROXY v2 signature: %x", h[:12])
	}
	if h[12] != 0x21 {
		t.Fatalf("version/command = %#x, want 0x21", h[12])
	}
	if h[13] != 0x11 {
		t.Fatalf("family/transport = %#x, want 0x11 (AF_INET+STREAM)", h[13])
	}
	blen := int(binary.BigEndian.Uint16(h[14:16]))
	if 16+blen != len(h) {
		t.Fatalf("declared body len %d + 16 != total %d", blen, len(h))
	}
	if !bytes.Contains(h, []byte("t13d1516h2_8daaf6152771_x")) {
		t.Fatal("JA4 TLV value not present in header")
	}
	// mixed families are not representable in one header -> nil
	if proxyV2Header(&net.TCPAddr{IP: net.ParseIP("2001:db8::1"), Port: 1}, dst, "x") != nil {
		t.Fatal("mixed v6/v4 should return nil")
	}
}
