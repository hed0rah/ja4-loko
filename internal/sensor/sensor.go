// Package sensor loads the tc clsact JA4+ transport sensor, attaches it to an
// interface's ingress and egress, and answers per-peer lookups with JA4T, JA4TS,
// JA4L and JA4LS. It satisfies server.TCPSource.
package sensor

import (
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/rlimit"

	"github.com/hed0rah/ja4-loko/internal/ja4"
	"github.com/hed0rah/ja4-loko/internal/server"
)

//go:generate go run github.com/cilium/ebpf/cmd/bpf2go@v0.15.0 -cc clang -cflags "-O2 -g -Wall -D__TARGET_ARCH_x86 -I/usr/include/x86_64-linux-gnu" -target bpfel -go-package sensor -type ja4lt_rec -type flow_key ja4lt ../../bpf/ja4lt.bpf.c

// Sensor owns the loaded objects and the two TCX attachments.
type Sensor struct {
	objs ja4ltObjects
	in   link.Link
	eg   link.Link
}

// Attach loads the sensor and attaches tc_in to ingress and tc_eg to egress via TCX
// (kernel 6.6+). Requires root. Both programs are observe-only (TC_ACT_OK).
func Attach(iface string) (*Sensor, error) {
	if err := rlimit.RemoveMemlock(); err != nil {
		return nil, fmt.Errorf("remove memlock: %w", err)
	}
	ifi, err := net.InterfaceByName(iface)
	if err != nil {
		return nil, fmt.Errorf("interface %q: %w", iface, err)
	}
	s := &Sensor{}
	if err := loadJa4ltObjects(&s.objs, nil); err != nil {
		return nil, fmt.Errorf("load bpf objects: %w", err)
	}
	s.in, err = link.AttachTCX(link.TCXOptions{Program: s.objs.TcIn, Attach: ebpf.AttachTCXIngress, Interface: ifi.Index})
	if err != nil {
		_ = s.objs.Close()
		return nil, fmt.Errorf("attach tcx ingress: %w", err)
	}
	s.eg, err = link.AttachTCX(link.TCXOptions{Program: s.objs.TcEg, Attach: ebpf.AttachTCXEgress, Interface: ifi.Index})
	if err != nil {
		_ = s.in.Close()
		_ = s.objs.Close()
		return nil, fmt.Errorf("attach tcx egress: %w", err)
	}
	return s, nil
}

// Lookup returns the transport-layer fingerprints captured for peer's connection.
// It handles IPv4, IPv4-mapped IPv6, and IPv6 peers, building the 16-byte key to
// match the layout the eBPF program stored (IPv4 in the first 4 bytes).
func (s *Sensor) Lookup(peer netip.AddrPort) (server.TCPInfo, bool) {
	var info server.TCPInfo
	addr := peer.Addr()
	key := ja4ltFlowKey{Port: peer.Port()}
	switch {
	case addr.Is4():
		a4 := addr.As4()
		copy(key.Addr[:4], a4[:])
	case addr.Is4In6():
		a4 := addr.Unmap().As4()
		copy(key.Addr[:4], a4[:])
	default: // IPv6
		a16 := addr.As16()
		copy(key.Addr[:], a16[:])
		key.IsV6 = 1
	}

	var rec ja4ltJa4ltRec
	if err := s.objs.Ja4ltMap.Lookup(&key, &rec); err != nil {
		return info, false
	}

	if rec.Flags&1 != 0 { // client SYN seen
		info.JA4T = ja4.JA4T(ja4.TCPParams{Window: rec.C_window, Options: optSlice(rec.C_opts, rec.C_nopts), MSS: rec.C_mss, WScale: rec.C_wscale})
	}
	if rec.Flags&2 != 0 { // server SYN-ACK seen
		info.JA4TS = ja4.JA4T(ja4.TCPParams{Window: rec.S_window, Options: optSlice(rec.S_opts, rec.S_nopts), MSS: rec.S_mss, WScale: rec.S_wscale}) + retransmits(rec)
		info.JA4LS = latency(rec.LatS, rec.S_ttl)
	}
	if rec.Flags&4 != 0 { // handshake-completing ACK seen -> client latency known
		info.JA4L = latency(rec.LatC, rec.C_ttl)
	}
	return info, info != server.TCPInfo{}
}

// record flag bits, mirroring ja4lt.bpf.c.
const (
	flagSYN      = 1 << 0
	flagSYNACK   = 1 << 1
	flagACK      = 1 << 2
	flagRST      = 1 << 3
	flagReported = 1 << 4
)

// Abandoned is a handshake this server answered but the client never completed: the
// SYN-ACK went out, was retransmitted or eventually reset, and no ACK ever came back.
// Such a client never reaches TLS, so the transport members are the only fingerprint
// it leaves, and the retransmit ladder in JA4TS says how long it stayed gone.
type Abandoned struct {
	Peer  netip.AddrPort
	JA4T  string
	JA4TS string
	TTL   uint8
}

// Sweep returns the abandoned handshakes recorded since the last call and marks them
// reported so a later sweep does not repeat them.
//
// Entries are marked rather than deleted. A client that is merely slow, one bad link
// and a retransmit, can still complete the handshake afterwards and be fingerprinted
// through Lookup as usual; deleting here would cost it its JA4T. The LRU reclaims the
// entry on its own once the map fills.
func (s *Sensor) Sweep() []Abandoned {
	var (
		out []Abandoned
		key ja4ltFlowKey
		rec ja4ltJa4ltRec
	)
	it := s.objs.Ja4ltMap.Iterate()
	for it.Next(&key, &rec) {
		if rec.Flags&flagSYNACK == 0 || rec.Flags&flagACK != 0 || rec.Flags&flagReported != 0 {
			continue
		}
		// a SYN-ACK with no answer yet is not abandoned, just young: wait for the
		// stack's first retransmit (about a second) to say the client is really gone.
		if rec.S_nrtx == 0 && rec.Flags&flagRST == 0 {
			continue
		}
		a := Abandoned{
			Peer:  netip.AddrPortFrom(keyAddr(key), key.Port),
			JA4TS: ja4.JA4T(ja4.TCPParams{Window: rec.S_window, Options: optSlice(rec.S_opts, rec.S_nopts), MSS: rec.S_mss, WScale: rec.S_wscale}) + retransmits(rec),
			TTL:   rec.C_ttl,
		}
		if rec.Flags&flagSYN != 0 {
			a.JA4T = ja4.JA4T(ja4.TCPParams{Window: rec.C_window, Options: optSlice(rec.C_opts, rec.C_nopts), MSS: rec.C_mss, WScale: rec.C_wscale})
		}
		rec.Flags |= flagReported
		if err := s.objs.Ja4ltMap.Update(&key, &rec, ebpf.UpdateExist); err != nil {
			continue // evicted under us; it will not be reported at all, which is fine
		}
		out = append(out, a)
	}
	return out
}

// keyAddr turns a map key back into an address. The family tag is what makes this
// unambiguous: the 16 address bytes alone cannot tell 1.2.3.4 from 0102:0304::.
func keyAddr(key ja4ltFlowKey) netip.Addr {
	if key.IsV6 == 0 {
		return netip.AddrFrom4([4]byte{key.Addr[0], key.Addr[1], key.Addr[2], key.Addr[3]})
	}
	return netip.AddrFrom16(key.Addr)
}

func optSlice(opts [24]uint8, n uint8) []uint8 {
	if int(n) > len(opts) {
		n = uint8(len(opts))
	}
	return opts[:n]
}

// retransmits renders the trailing JA4TS section, matching what FoxIO's JA4TScan
// emits: the intervals in seconds between successive SYN-ACK sends, joined by "-",
// with "-R<n>" appended if the stack gave up and sent a RST (e.g. "1-2-4-8-R6").
// Every number is a gap from the previous packet, the RST included. JA4TScan does
// not state what its R value is measured from; an interval keeps it consistent with
// the rest of the sequence.
//
// It is empty for any handshake the client completed, which is every handshake that
// reaches a request, so a served connection's JA4TS keeps the plain four-part form.
// It is non-empty only for the abandoned ones Sweep reports: a client that opened a
// connection and walked away.
func retransmits(rec ja4ltJa4ltRec) string {
	if rec.S_nrtx == 0 && rec.Flags&8 == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteByte('_')
	n := int(rec.S_nrtx)
	if n > len(rec.S_rtx) {
		n = len(rec.S_rtx)
	}
	for i := 0; i < n; i++ {
		if i > 0 {
			b.WriteByte('-')
		}
		b.WriteString(strconv.FormatUint(uint64(rec.S_rtx[i]), 10))
	}
	if rec.Flags&8 != 0 {
		if n > 0 {
			b.WriteByte('-')
		}
		b.WriteString("R")
		b.WriteString(strconv.FormatUint(uint64(rec.S_rst), 10))
	}
	return b.String()
}

// latency renders a JA4L / JA4LS string: "<microseconds>_<ttl>".
func latency(us uint32, ttl uint8) string {
	return strconv.FormatUint(uint64(us), 10) + "_" + strconv.FormatUint(uint64(ttl), 10)
}

// Close detaches both programs and frees the objects.
func (s *Sensor) Close() error {
	if s.eg != nil {
		_ = s.eg.Close()
	}
	if s.in != nil {
		_ = s.in.Close()
	}
	return s.objs.Close()
}
