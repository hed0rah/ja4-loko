package server

import (
	"errors"
	"net"
	"time"

	"github.com/hed0rah/ja4-loko/internal/ja4"
)

// peekClientHello reads the raw TLS ClientHello record(s) off conn WITHOUT
// consuming them from the stream: it returns the parsed ClientHello plus a
// net.Conn that replays the exact bytes read, so the standard crypto/tls
// handshake still sees an untouched stream. This is what lets ja4-loko compute a
// wire-accurate JA4 (GREASE, extension order, every extension present) that a
// tls.ClientHelloInfo callback cannot, since Go strips GREASE and hides raw order.
//
// It is safe to read until ParseRecord succeeds because a client sends its
// ClientHello and then blocks waiting for the ServerHello, so there is nothing
// past the ClientHello to accidentally over-read.
func peekClientHello(conn net.Conn, deadline time.Time) (*ja4.ClientHello, *prefixConn, error) {
	_ = conn.SetReadDeadline(deadline)

	// A real ClientHello is well under 16 KB (one TLS record). Cap the buffer so a
	// client that streams a never-completing "record" cannot grow it without bound.
	const maxClientHello = 64 << 10

	buf := make([]byte, 0, 2048)
	tmp := make([]byte, 2048)
	for {
		n, err := conn.Read(tmp)
		if n > 0 {
			buf = append(buf, tmp[:n]...)
			if ch, perr := ja4.ParseRecord(buf); perr == nil {
				_ = conn.SetReadDeadline(time.Time{})
				raw := make([]byte, len(buf))
				copy(raw, buf)
				return ch, &prefixConn{Conn: conn, prefix: buf, raw: raw}, nil
			}
			// otherwise: incomplete record, keep reading
		}
		if len(buf) > maxClientHello {
			return nil, &prefixConn{Conn: conn, prefix: buf}, errClientHelloTooBig
		}
		if err != nil {
			return nil, &prefixConn{Conn: conn, prefix: buf}, err
		}
	}
}

var errClientHelloTooBig = errors.New("server: ClientHello exceeds size cap")

// prefixConn serves prefix bytes before delegating to the underlying Conn on reads,
// and captures the first ~2KB it writes so the server can recover its own ServerHello
// (the first outbound handshake record) for JA4S. The capture is bounded and never
// alters the bytes actually sent.
type prefixConn struct {
	net.Conn
	prefix []byte // ClientHello bytes still to be replayed into crypto/tls
	raw    []byte // immutable copy of the full ClientHello record (for the replay corpus)
	out    []byte
	outCap bool
}

// clientHelloRaw returns the captured raw ClientHello record (full TLS record,
// wire-faithful: GREASE and extension order intact). Empty on error paths.
func (c *prefixConn) clientHelloRaw() []byte { return c.raw }

func (c *prefixConn) Read(p []byte) (int, error) {
	if len(c.prefix) > 0 {
		n := copy(p, c.prefix)
		c.prefix = c.prefix[n:]
		return n, nil
	}
	return c.Conn.Read(p)
}

func (c *prefixConn) Write(p []byte) (int, error) {
	if !c.outCap {
		c.out = append(c.out, p...)
		if len(c.out) >= 2048 {
			c.outCap = true
		}
	}
	return c.Conn.Write(p)
}

// serverHello returns the captured outbound bytes (the ServerHello record leads them).
func (c *prefixConn) serverHello() []byte { return c.out }
