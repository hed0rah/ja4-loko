package ja4

import (
	"encoding/binary"
	"errors"
)

const (
	recordTypeHandshake  = 0x16
	handshakeClientHello = 0x01
)

var (
	errNotHandshake  = errors.New("ja4: not a TLS handshake record")
	errNotClientHell = errors.New("ja4: first handshake message is not a ClientHello")
)

// ParseRecord takes raw bytes read from a TCP connection (one or more TLS records)
// and extracts + parses the ClientHello. A ClientHello can be fragmented across
// several handshake records, so we reassemble the handshake message body before
// parsing. Returns the ClientHello and the total number of raw bytes consumed
// (so a caller can know how much of its buffer was the handshake).
func ParseRecord(b []byte) (*ClientHello, error) {
	var msg []byte
	off := 0
	for {
		if len(b)-off < 5 {
			return nil, errShort
		}
		if b[off] != recordTypeHandshake {
			return nil, errNotHandshake
		}
		recLen := int(binary.BigEndian.Uint16(b[off+3 : off+5]))
		if len(b)-off-5 < recLen {
			return nil, errShort
		}
		msg = append(msg, b[off+5:off+5+recLen]...)
		off += 5 + recLen

		// Do we have the full handshake message yet? Need at least the 4-byte header.
		if len(msg) < 4 {
			continue
		}
		if msg[0] != handshakeClientHello {
			return nil, errNotClientHell
		}
		hsLen := int(msg[1])<<16 | int(msg[2])<<8 | int(msg[3])
		if len(msg)-4 >= hsLen {
			return ParseClientHello(msg[4 : 4+hsLen])
		}
		// need more records to complete the fragmented ClientHello
	}
}
