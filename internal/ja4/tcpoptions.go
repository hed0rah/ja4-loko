package ja4

import "fmt"

// TCP option kinds we know how to serialize/parse. JA4T only records the kind
// sequence (plus MSS and window-scale values), so option payloads other than MSS and
// window-scale carry no fingerprint information and are emitted as well-formed
// zero/placeholder data.
const (
	optEOL       = 0 // End of option list (1 byte)
	optNOP       = 1 // No-op (1 byte)
	optMSS       = 2 // Maximum segment size (len 4)
	optWScale    = 3 // Window scale (len 3)
	optSACKPerm  = 4 // SACK permitted (len 2)
	optTimestamp = 8 // Timestamps (len 10)
)

// BuildTCPOptions serialises a TCPParams option-kind sequence into real TCP option
// bytes, using p.MSS and p.WScale for the MSS and window-scale options. The result
// reproduces p's JA4T (window is a TCP-header field, handled separately by callers).
// Timestamp values are zeroed since they do not affect JA4T. Returns an error on an
// option kind it cannot size.
func BuildTCPOptions(p TCPParams) ([]byte, error) {
	var b []byte
	for _, k := range p.Options {
		switch k {
		case optEOL, optNOP:
			b = append(b, k)
		case optMSS:
			b = append(b, optMSS, 4, byte(p.MSS>>8), byte(p.MSS))
		case optWScale:
			b = append(b, optWScale, 3, p.WScale)
		case optSACKPerm:
			b = append(b, optSACKPerm, 2)
		case optTimestamp:
			b = append(b, optTimestamp, 10, 0, 0, 0, 0, 0, 0, 0, 0)
		default:
			return nil, fmt.Errorf("ja4: cannot serialize TCP option kind %d", k)
		}
	}
	return b, nil
}

// ParseTCPOptions walks a TCP option byte region exactly as the JA4T sensor does: it
// records every option kind in order (including EOL/padding), extracts the MSS and
// window-scale values, and returns them as a TCPParams (Window left zero for the
// caller to fill). This is the userspace reference for the eBPF option walk.
func ParseTCPOptions(b []byte) TCPParams {
	var p TCPParams
	for i := 0; i < len(b); {
		k := b[i]
		p.Options = append(p.Options, k)
		if k == optEOL || k == optNOP {
			i++
			continue
		}
		if i+1 >= len(b) {
			break
		}
		l := int(b[i+1])
		if l < 2 {
			break
		}
		if k == optMSS && i+4 <= len(b) {
			p.MSS = uint16(b[i+2])<<8 | uint16(b[i+3])
		} else if k == optWScale && i+3 <= len(b) {
			p.WScale = b[i+2]
		}
		i += l
	}
	return p
}
