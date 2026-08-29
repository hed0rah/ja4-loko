package server

import (
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/hed0rah/ja4-loko/internal/ja4"
)

// Transparent TLS-passthrough ("quiet MITM") mode.
//
// Unlike -proxy (which terminates TLS), passthrough NEVER decrypts. It peeks the
// cleartext ClientHello (which is all JA4 needs), computes JA4/JA4T/JA4L, then
// splices the raw TCP stream to the backend, which does the real TLS termination
// and vhost routing exactly as before. ja4-loko holds no private key and cannot
// break TLS, so it is safe to drop in front of a multi-vhost nginx: nginx keeps
// its certs and config untouched.
//
// Because the payload stays encrypted, passthrough yields JA4 + JA4T + JA4L but not
// JA4H (that needs termination). The fingerprint is handed downstream out-of-band:
//   - default: nothing is injected; the JSON log is the record (correlate by 4-tuple).
//   - -proxy-proto: a PROXY protocol v2 header is prepended to the backend connection
//     carrying the real client address plus a custom TLV with the JA4 string, which
//     nginx reads natively (listen ... proxy_protocol) to log the real IP + JA4.

// splice fingerprints the peeked ClientHello, then relays the connection to the
// passthrough backend in both directions until either side closes.
func (s *Server) splice(client net.Conn, replay *prefixConn, ch *ja4.ClientHello) {
	res := Result{
		Time: time.Now().UTC(),
		Peer: client.RemoteAddr().String(),
		SNI:  ch.ServerName,
		JA4:  ja4.JA4(ch, "t"),
		JA4R: ja4.JA4R(ch, "t"),
		ALPN: ch.ALPNProtocols,
	}
	// -only scoping: connections to other vhosts still splice through, but are not
	// logged/collected, so you can watch a single site behind a multi-vhost backend.
	if s.inScope(ch.ServerName) {
		if s.TCPSource != nil {
			if ap, err := netip.ParseAddrPort(res.Peer); err == nil {
				if info, ok := s.TCPSource.Lookup(ap); ok {
					res.JA4T, res.JA4TS = info.JA4T, info.JA4TS
					res.JA4L, res.JA4LS = info.JA4L, info.JA4LS
				}
			}
		}
		if s.Catalog != nil {
			res.Labels = s.Catalog.Lookup(res.JA4, "")
		}
		s.emit(res)
		if s.Stats != nil {
			s.Stats.Record(res)
		}
		if s.CollectDir != "" && saveClientHello(s.CollectDir, res.JA4, replay.clientHelloRaw()) {
			s.Log.Printf("collected new ClientHello: %s", res.JA4)
		}
	}

	back, err := net.DialTimeout("tcp", s.Passthrough, 10*time.Second)
	if err != nil {
		s.Log.Printf("passthrough: backend %s unreachable: %v", s.Passthrough, err)
		return
	}
	defer back.Close()

	// optional PROXY protocol v2 header, so nginx sees the real client IP + the JA4.
	if s.ProxyProto {
		if hdr := proxyV2Header(client.RemoteAddr(), client.LocalAddr(), res.JA4); hdr != nil {
			if _, err := back.Write(hdr); err != nil {
				return
			}
		}
	}

	// relay both directions. reads from replay yield the buffered ClientHello first,
	// then the live client stream; the reverse direction is the backend's response.
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); _, _ = io.Copy(back, replay); halfClose(back) }()
	go func() { defer wg.Done(); _, _ = io.Copy(client, back); halfClose(client) }()
	wg.Wait()
}

// halfClose signals EOF to the peer if the conn supports it, so the other copy
// direction can drain and finish instead of hanging on a half-open stream.
func halfClose(c net.Conn) {
	if cw, ok := c.(interface{ CloseWrite() error }); ok {
		_ = cw.CloseWrite()
	}
}

// proxyV2Header builds a PROXY protocol v2 header for a TCP connection, carrying the
// real src/dst plus a custom TLV (type 0xE4) holding the JA4 string. Returns nil if
// the addresses are not both IPv4 or both IPv6 TCP addrs (mixed families are not
// representable in one header; the caller then just omits it).
func proxyV2Header(src, dst net.Addr, ja4str string) []byte {
	s, ok1 := src.(*net.TCPAddr)
	d, ok2 := dst.(*net.TCPAddr)
	if !ok1 || !ok2 {
		return nil
	}
	s4, d4 := s.IP.To4(), d.IP.To4()
	var fam byte
	var addrs []byte
	switch {
	case s4 != nil && d4 != nil:
		fam = 0x11 // AF_INET + STREAM
		addrs = append(addrs, s4...)
		addrs = append(addrs, d4...)
	case s4 == nil && d4 == nil && s.IP.To16() != nil && d.IP.To16() != nil:
		fam = 0x21 // AF_INET6 + STREAM
		addrs = append(addrs, s.IP.To16()...)
		addrs = append(addrs, d.IP.To16()...)
	default:
		return nil
	}
	ports := make([]byte, 4)
	binary.BigEndian.PutUint16(ports[0:2], uint16(s.Port))
	binary.BigEndian.PutUint16(ports[2:4], uint16(d.Port))

	// custom TLV: type(1) + len(2) + value
	const pp2TypeJA4 = 0xE4
	tlv := make([]byte, 3+len(ja4str))
	tlv[0] = pp2TypeJA4
	binary.BigEndian.PutUint16(tlv[1:3], uint16(len(ja4str)))
	copy(tlv[3:], ja4str)

	body := append(append(addrs, ports...), tlv...)

	hdr := make([]byte, 0, 16+len(body))
	hdr = append(hdr, 0x0D, 0x0A, 0x0D, 0x0A, 0x00, 0x0D, 0x0A, 0x51, 0x55, 0x49, 0x54, 0x0A) // v2 signature
	hdr = append(hdr, 0x21)                                                                   // version 2, command PROXY
	hdr = append(hdr, fam)                                                                    // family + transport
	l := make([]byte, 2)
	binary.BigEndian.PutUint16(l, uint16(len(body)))
	hdr = append(hdr, l...)
	hdr = append(hdr, body...)
	return hdr
}
