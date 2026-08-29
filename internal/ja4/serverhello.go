package ja4

import (
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
)

const handshakeServerHello = 0x02

var errNotServerHello = errors.New("ja4: first handshake message is not a ServerHello")

// ServerHello holds the ServerHello fields JA4S needs.
type ServerHello struct {
	LegacyVersion   uint16
	CipherSuite     uint16
	Extensions      []uint16 // in wire order
	SelectedVersion uint16   // from supported_versions (0 if absent)
	ALPN            string   // selected ALPN ("" if none)
}

// ParseServerHelloRecord extracts and parses the ServerHello from raw record bytes
// (one or more TLS records), reassembling a fragmented handshake message.
func ParseServerHelloRecord(b []byte) (*ServerHello, error) {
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
		if len(msg) < 4 {
			continue
		}
		if msg[0] != handshakeServerHello {
			return nil, errNotServerHello
		}
		hsLen := int(msg[1])<<16 | int(msg[2])<<8 | int(msg[3])
		if len(msg)-4 >= hsLen {
			return ParseServerHello(msg[4 : 4+hsLen])
		}
	}
}

// ParseServerHello parses a ServerHello handshake message body.
func ParseServerHello(b []byte) (*ServerHello, error) {
	sh := &ServerHello{}
	r := reader{b: b}
	var ok bool
	if sh.LegacyVersion, ok = r.u16(); !ok {
		return nil, errShort
	}
	if !r.skip(32) { // random
		return nil, errShort
	}
	if _, ok = r.vec8(); !ok { // session_id
		return nil, errShort
	}
	if sh.CipherSuite, ok = r.u16(); !ok {
		return nil, errShort
	}
	if !r.skip(1) { // legacy_compression_method
		return nil, errShort
	}
	extAll, ok := r.vec16()
	if !ok {
		return sh, nil // TLS 1.2 ServerHello may omit extensions
	}
	er := reader{b: extAll}
	for er.remaining() >= 4 {
		etype, _ := er.u16()
		edata, ok := er.vec16()
		if !ok {
			return nil, errShort
		}
		sh.Extensions = append(sh.Extensions, etype)
		switch etype {
		case extSupportedVersions:
			// In a ServerHello this is a single 2-byte selected version, not a vector.
			if len(edata) >= 2 {
				sh.SelectedVersion = binary.BigEndian.Uint16(edata)
			}
		case extALPN:
			pr := reader{b: edata}
			if list, ok := pr.vec16(); ok {
				lr := reader{b: list}
				if name, ok := lr.vec8(); ok {
					sh.ALPN = string(name)
				}
			}
		}
	}
	return sh, nil
}

// JA4S computes the JA4S TLS-server fingerprint. proto is "t" or "q".
//
//	<proto><version><ext_count><alpn>_<chosen_cipher>_<sha256[:12] of extensions in order>
//
// Unlike JA4, the extension list is NOT sorted: the server controls its order.
func JA4S(sh *ServerHello, proto string) string {
	ver := sh.LegacyVersion
	if sh.SelectedVersion != 0 {
		ver = sh.SelectedVersion
	}
	alpn := "00"
	if sh.ALPN != "" {
		alpn = alpnMarker([]string{sh.ALPN})
	}
	exts := filterGREASE(sh.Extensions)
	a := proto + tlsVersionString(ver) + count2(len(exts)) + alpn
	b := fmt.Sprintf("%04x", sh.CipherSuite)
	c := "000000000000"
	if len(exts) > 0 {
		c = hash12(strings.Join(hexList(exts), ","))
	}
	return a + "_" + b + "_" + c
}
