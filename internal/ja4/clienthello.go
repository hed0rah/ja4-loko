package ja4

import (
	"encoding/binary"
	"errors"
)

// ClientHello holds the fields of a parsed TLS ClientHello that JA4 needs. Values
// are kept in wire order and NOT filtered for GREASE here; the JA4 computation
// decides what to strip, since GREASE is stripped for hashing but the ALPN/version
// selection has its own rules.
type ClientHello struct {
	// LegacyVersion is the ClientHello.legacy_version field (record-layer sees 0x0303
	// for anything TLS 1.2+). Used only as a fallback when supported_versions is absent.
	LegacyVersion uint16

	CipherSuites []uint16
	Extensions   []uint16 // extension types in wire order

	SNIPresent        bool
	ServerName        string   // the SNI host_name, if present (not part of JA4; for routing/scoping/logging)
	SupportedVersions []uint16 // from ext 0x002b, in wire order
	ALPNProtocols     []string // from ext 0x0010, in wire order
	SignatureSchemes  []uint16 // from ext 0x000d, in wire order
}

var errShort = errors.New("ja4: truncated ClientHello")

const (
	extServerName        = 0x0000
	extSupportedGroups   = 0x000a
	extSignatureAlgos    = 0x000d
	extALPN              = 0x0010
	extSupportedVersions = 0x002b
)

// ParseClientHello parses a raw TLS handshake ClientHello message body. The input
// must be the handshake message payload (starting at the ClientHello struct, i.e.
// legacy_version), NOT including the 1-byte handshake type / 3-byte length header
// and NOT including the TLS record header. Use ParseRecord for raw record bytes.
func ParseClientHello(b []byte) (*ClientHello, error) {
	ch := &ClientHello{}
	r := reader{b: b}

	var ok bool
	if ch.LegacyVersion, ok = r.u16(); !ok {
		return nil, errShort
	}
	if !r.skip(32) { // random
		return nil, errShort
	}
	if sid, ok := r.vec8(); !ok { // session_id
		_ = sid
		return nil, errShort
	}

	cs, ok := r.vec16()
	if !ok {
		return nil, errShort
	}
	for len(cs) >= 2 {
		ch.CipherSuites = append(ch.CipherSuites, binary.BigEndian.Uint16(cs))
		cs = cs[2:]
	}

	if _, ok := r.vec8(); !ok { // compression_methods
		return nil, errShort
	}

	// extensions are optional in the wire format (TLS 1.0/1.1) but always present
	// for anything that produces an interesting JA4.
	extAll, ok := r.vec16()
	if !ok {
		return ch, nil
	}
	er := reader{b: extAll}
	for er.remaining() >= 4 {
		etype, _ := er.u16()
		edata, ok := er.vec16()
		if !ok {
			return nil, errShort
		}
		ch.Extensions = append(ch.Extensions, etype)
		if err := ch.parseExtension(etype, edata); err != nil {
			return nil, err
		}
	}
	return ch, nil
}

func (ch *ClientHello) parseExtension(etype uint16, data []byte) error {
	switch etype {
	case extServerName:
		ch.SNIPresent = true
		// server_name: 2-byte ServerNameList len, then [type(1) len(2) host]...
		// only the SNI-content is read here (JA4 itself ignores it); best-effort.
		if len(data) >= 2 {
			listLen := int(binary.BigEndian.Uint16(data[:2]))
			if list := data[2:]; len(list) >= listLen && listLen >= 3 {
				list = list[:listLen]
				if list[0] == 0 { // host_name
					hl := int(binary.BigEndian.Uint16(list[1:3]))
					if len(list) >= 3+hl {
						ch.ServerName = string(list[3 : 3+hl])
					}
				}
			}
		}
	case extSupportedVersions:
		// ClientHello form: 1-byte list length, then 2-byte versions.
		r := reader{b: data}
		list, ok := r.vec8()
		if !ok {
			return errShort
		}
		for len(list) >= 2 {
			ch.SupportedVersions = append(ch.SupportedVersions, binary.BigEndian.Uint16(list))
			list = list[2:]
		}
	case extSignatureAlgos:
		r := reader{b: data}
		list, ok := r.vec16()
		if !ok {
			return errShort
		}
		for len(list) >= 2 {
			ch.SignatureSchemes = append(ch.SignatureSchemes, binary.BigEndian.Uint16(list))
			list = list[2:]
		}
	case extALPN:
		r := reader{b: data}
		list, ok := r.vec16() // ProtocolNameList
		if !ok {
			return errShort
		}
		lr := reader{b: list}
		for lr.remaining() > 0 {
			name, ok := lr.vec8()
			if !ok {
				return errShort
			}
			ch.ALPNProtocols = append(ch.ALPNProtocols, string(name))
		}
	}
	return nil
}

// reader is a minimal big-endian cursor over a byte slice.
type reader struct {
	b []byte
}

func (r *reader) remaining() int { return len(r.b) }

func (r *reader) u16() (uint16, bool) {
	if len(r.b) < 2 {
		return 0, false
	}
	v := binary.BigEndian.Uint16(r.b)
	r.b = r.b[2:]
	return v, true
}

func (r *reader) skip(n int) bool {
	if len(r.b) < n {
		return false
	}
	r.b = r.b[n:]
	return true
}

// vec8 reads a 1-byte-length-prefixed vector and returns its body.
func (r *reader) vec8() ([]byte, bool) {
	if len(r.b) < 1 {
		return nil, false
	}
	n := int(r.b[0])
	if len(r.b) < 1+n {
		return nil, false
	}
	body := r.b[1 : 1+n]
	r.b = r.b[1+n:]
	return body, true
}

// vec16 reads a 2-byte-length-prefixed vector and returns its body.
func (r *reader) vec16() ([]byte, bool) {
	if len(r.b) < 2 {
		return nil, false
	}
	n := int(binary.BigEndian.Uint16(r.b))
	if len(r.b) < 2+n {
		return nil, false
	}
	body := r.b[2 : 2+n]
	r.b = r.b[2+n:]
	return body, true
}
