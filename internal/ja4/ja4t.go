package ja4

import (
	"fmt"
	"strconv"
	"strings"
)

// TCPParams are the raw JA4T inputs recovered from a client SYN. They come from the
// eBPF sensor's map record (bpf/ja4lt.bpf.c); this type is the userspace mirror of
// struct ja4lt_rec. Options holds the TCP option kinds in wire order, including any
// End-of-Option-List / padding zeros, which JA4T deliberately encodes.
type TCPParams struct {
	Window  uint16
	Options []uint8
	MSS     uint16
	WScale  uint8
}

// JA4T assembles the transport-layer fingerprint:
//
//	<window>_<option-kinds joined by ->_<mss>_<wscale>
//
// e.g. 65535_2-4-8-1-3_1460_8 (Ubuntu). Option kind order is the discriminating
// field: it is what separates OS TCP stacks and it is not sorted.
func JA4T(p TCPParams) string {
	opts := "00" // no options renders as "00" per the reference
	if len(p.Options) > 0 {
		kinds := make([]string, len(p.Options))
		for i, k := range p.Options {
			kinds[i] = strconv.Itoa(int(k))
		}
		opts = strings.Join(kinds, "-")
	}
	return strings.Join([]string{
		strconv.Itoa(int(p.Window)),
		opts,
		fmt.Sprintf("%02d", p.MSS), // MSS is %02u: min 2 digits, "00" when absent
		strconv.Itoa(int(p.WScale)),
	}, "_")
}
