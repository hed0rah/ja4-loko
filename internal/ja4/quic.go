package ja4

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io"

	"golang.org/x/crypto/hkdf"
)

// QUIC JA4 support: a QUIC client's TLS ClientHello is carried inside the encrypted
// Initial packet's CRYPTO frames. To fingerprint it we derive the well-known Initial
// keys from the Destination Connection ID (RFC 9001 s5.2), remove header protection,
// AEAD-decrypt the payload, reassemble the CRYPTO frames, and parse the ClientHello.
// The result feeds JA4 with proto "q".

// initialSaltV1 is the QUIC v1 Initial salt (RFC 9001 s5.2).
var initialSaltV1 = []byte{
	0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17,
	0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a,
}

var (
	errNotQUICInitial = errors.New("ja4: not a QUIC v1 Initial packet")
	errQUICShort      = errors.New("ja4: truncated QUIC packet")
	errNoClientHello  = errors.New("ja4: no ClientHello in QUIC CRYPTO frames")
)

// maxCryptoLen bounds the reassembled CRYPTO stream; a ClientHello is a few KB.
const maxCryptoLen = 64 << 10

// ParseQUICInitial decrypts a QUIC v1 Initial packet (a UDP payload) and returns the
// client's TLS ClientHello. Only the client Initial (which carries the ClientHello)
// is handled; coalesced packets after the first are ignored.
func ParseQUICInitial(pkt []byte) (*ClientHello, error) {
	if len(pkt) < 7 {
		return nil, errQUICShort
	}
	// long header, fixed bit set, Initial type (00)
	if pkt[0]&0x80 == 0 || pkt[0]&0x40 == 0 || (pkt[0]&0x30)>>4 != 0 {
		return nil, errNotQUICInitial
	}
	if binary.BigEndian.Uint32(pkt[1:5]) != 0x00000001 {
		return nil, errNotQUICInitial // QUIC v1 only
	}

	off := 5
	dcidLen := int(pkt[off])
	off++
	if off+dcidLen > len(pkt) {
		return nil, errQUICShort
	}
	dcid := pkt[off : off+dcidLen]
	off += dcidLen
	if off >= len(pkt) {
		return nil, errQUICShort
	}
	scidLen := int(pkt[off])
	off++
	off += scidLen
	// token
	tokenLen, n := readVarint(pkt, off)
	if n == 0 {
		return nil, errQUICShort
	}
	off = n + int(tokenLen)
	// length (packet number + payload)
	length, n := readVarint(pkt, off)
	if n == 0 || n+int(length) > len(pkt) {
		return nil, errQUICShort
	}
	pnOffset := n

	key, iv, hp, err := clientInitialKeys(dcid)
	if err != nil {
		return nil, err
	}

	// header protection: sample the 16 bytes at pnOffset+4
	if pnOffset+4+16 > len(pkt) {
		return nil, errQUICShort
	}
	block, err := aes.NewCipher(hp)
	if err != nil {
		return nil, err
	}
	mask := make([]byte, 16)
	block.Encrypt(mask, pkt[pnOffset+4:pnOffset+4+16])

	hdr := make([]byte, pnOffset+4)
	copy(hdr, pkt[:pnOffset+4])
	hdr[0] ^= mask[0] & 0x0f
	pnLen := int(hdr[0]&0x03) + 1
	hdr = hdr[:pnOffset+pnLen]

	var pn uint64
	for i := 0; i < pnLen; i++ {
		hdr[pnOffset+i] = pkt[pnOffset+i] ^ mask[1+i]
		pn = pn<<8 | uint64(hdr[pnOffset+i])
	}

	// AEAD decrypt: nonce = iv XOR pn (right-aligned), AAD = the unprotected header
	nonce := make([]byte, 12)
	copy(nonce, iv)
	for i := 0; i < 8; i++ {
		nonce[11-i] ^= byte(pn >> (8 * i))
	}
	aead, err := newAESGCM(key)
	if err != nil {
		return nil, err
	}
	// length covers the packet number + payload; a length shorter than the packet
	// number would make the ciphertext slice bounds invalid. (pnOffset+length is
	// already known to be within the packet.)
	if int(length) < pnLen {
		return nil, errQUICShort
	}
	ct := pkt[pnOffset+pnLen : pnOffset+int(length)]
	plain, err := aead.Open(nil, nonce, ct, hdr)
	if err != nil {
		return nil, err
	}

	crypto, err := reassembleCrypto(plain)
	if err != nil {
		return nil, err
	}
	// CRYPTO data is the TLS handshake message: type(1)=ClientHello + len(3) + body.
	if len(crypto) < 4 || crypto[0] != handshakeClientHello {
		return nil, errNoClientHello
	}
	hsLen := int(crypto[1])<<16 | int(crypto[2])<<8 | int(crypto[3])
	if len(crypto)-4 < hsLen {
		return nil, errQUICShort
	}
	return ParseClientHello(crypto[4 : 4+hsLen])
}

func clientInitialKeys(dcid []byte) (key, iv, hp []byte, err error) {
	initial := hkdf.Extract(sha256.New, dcid, initialSaltV1)
	client := hkdfExpandLabel(initial, "client in", 32)
	return hkdfExpandLabel(client, "quic key", 16),
		hkdfExpandLabel(client, "quic iv", 12),
		hkdfExpandLabel(client, "quic hp", 16), nil
}

// hkdfExpandLabel is the TLS 1.3 HKDF-Expand-Label (RFC 8446 s7.1).
func hkdfExpandLabel(secret []byte, label string, length int) []byte {
	full := "tls13 " + label
	info := make([]byte, 0, 4+len(full))
	info = append(info, byte(length>>8), byte(length), byte(len(full)))
	info = append(info, full...)
	info = append(info, 0) // zero-length context
	out := make([]byte, length)
	_, _ = io.ReadFull(hkdf.Expand(sha256.New, secret, info), out)
	return out
}

func newAESGCM(key []byte) (cipher.AEAD, error) {
	b, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(b)
}

// reassembleCrypto walks QUIC frames in a decrypted Initial payload and reassembles
// the CRYPTO stream (ordered by offset) into a contiguous handshake buffer.
func reassembleCrypto(p []byte) ([]byte, error) {
	type chunk struct {
		off  uint64
		data []byte
	}
	var chunks []chunk
	var maxEnd uint64
	i := 0
	for i < len(p) {
		ft := p[i]
		i++
		switch {
		case ft == 0x00: // PADDING
		case ft == 0x01: // PING
		case ft == 0x02 || ft == 0x03: // ACK
			var rangeCount uint64
			for j := 0; j < 4; j++ { // largest, delay, range count, first range
				v, n := readVarint(p, i)
				if n == 0 {
					return nil, errQUICShort
				}
				if j == 2 {
					rangeCount = v
				}
				i = n
			}
			for r := uint64(0); r < rangeCount; r++ { // gap, length pairs
				for j := 0; j < 2; j++ {
					_, n := readVarint(p, i)
					if n == 0 {
						return nil, errQUICShort
					}
					i = n
				}
			}
			if ft == 0x03 { // ECN counts: ECT0, ECT1, CE
				for j := 0; j < 3; j++ {
					_, n := readVarint(p, i)
					if n == 0 {
						return nil, errQUICShort
					}
					i = n
				}
			}
		case ft == 0x06: // CRYPTO
			cOff, n := readVarint(p, i)
			if n == 0 {
				return nil, errQUICShort
			}
			cLen, n2 := readVarint(p, n)
			if n2 == 0 || n2+int(cLen) > len(p) {
				return nil, errQUICShort
			}
			// bound the reassembly buffer: a ClientHello is a few KB. This also
			// guards against a huge/overflowing cOff forcing a giant allocation.
			if cOff > maxCryptoLen || cLen > maxCryptoLen || cOff+cLen > maxCryptoLen {
				return nil, errQUICShort
			}
			chunks = append(chunks, chunk{cOff, p[n2 : n2+int(cLen)]})
			if cOff+cLen > maxEnd {
				maxEnd = cOff + cLen
			}
			i = n2 + int(cLen)
		default:
			// any other frame type ends useful parsing for our purposes
			i = len(p)
		}
	}
	if maxEnd == 0 {
		return nil, errNoClientHello
	}
	out := make([]byte, maxEnd)
	for _, c := range chunks {
		copy(out[c.off:], c.data)
	}
	return out, nil
}

// readVarint decodes a QUIC variable-length integer (RFC 9000 s16) at b[off],
// returning the value and the offset just past it (0 on error).
func readVarint(b []byte, off int) (uint64, int) {
	if off < 0 || off >= len(b) {
		return 0, 0
	}
	prefix := b[off] >> 6
	n := 1 << prefix
	if off+n > len(b) {
		return 0, 0
	}
	v := uint64(b[off] & 0x3f)
	for i := 1; i < n; i++ {
		v = v<<8 | uint64(b[off+i])
	}
	return v, off + n
}
