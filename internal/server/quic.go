package server

import (
	"net"
	"time"

	"github.com/hed0rah/ja4-loko/internal/ja4"
)

// ServeQUIC listens for UDP datagrams and fingerprints QUIC clients: it decrypts each
// QUIC v1 Initial, recovers the TLS ClientHello, and computes JA4 with proto "q". It
// does not complete a QUIC handshake (a full QUIC server is out of scope): it
// fingerprints the Initial and logs it, which is all a passive rig needs. Retransmits
// of the same Initial are de-duplicated per peer.
func (s *Server) ServeQUIC(addr string) error {
	pc, err := net.ListenPacket("udp", addr)
	if err != nil {
		return err
	}
	s.Log.Printf("ja4-loko QUIC fingerprinting on udp %s", addr)

	seen := make(map[string]struct{})
	buf := make([]byte, 2048)
	for {
		n, peer, err := pc.ReadFrom(buf)
		if err != nil {
			return err
		}
		s.handleQUICDatagram(buf[:n], peer, seen)
	}
}

// maxQUICSeen bounds the retransmit-dedup set. QUIC is connectionless UDP with no
// path validation here, so the source is spoofable; the set is cleared when it fills
// rather than growing without limit.
const maxQUICSeen = 16384

func (s *Server) handleQUICDatagram(pkt []byte, peer net.Addr, seen map[string]struct{}) {
	// a malformed datagram must not kill the QUIC loop goroutine.
	defer func() {
		if r := recover(); r != nil {
			s.Log.Printf("recovered quic panic from %v: %v", peer, r)
		}
	}()
	ch, err := ja4.ParseQUICInitial(pkt)
	if err != nil {
		return // not a QUIC v1 Initial we can read
	}
	res := Result{
		Time: time.Now().UTC(),
		Peer: peer.String(),
		JA4:  ja4.JA4(ch, "q"),
		JA4R: ja4.JA4R(ch, "q"),
		ALPN: ch.ALPNProtocols,
	}
	key := res.Peer + "|" + res.JA4
	if _, dup := seen[key]; dup {
		return // retransmitted Initial
	}
	if len(seen) >= maxQUICSeen {
		for k := range seen {
			delete(seen, k)
		}
	}
	seen[key] = struct{}{}

	if s.Catalog != nil {
		res.Labels = s.Catalog.Lookup(res.JA4)
	}
	s.emit(res)
	if s.Stats != nil {
		s.Stats.Record(res)
	}
}
