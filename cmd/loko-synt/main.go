// Command loko-synt crafts and sends a single TCP SYN with an arbitrary JA4T
// fingerprint, using a raw socket. It is the reliable way to emit any transport
// fingerprint for validating the JA4T sensor, independent of the host kernel's TCP
// stack and of how far the eBPF egress rewriter has progressed.
//
//	sudo loko-synt -target 127.0.0.1:8443 -profile windows
//
// The SYN does not open a real connection (there is no socket behind it, so the peer
// RSTs the SYN-ACK); the point is that the sensor captures the SYN's options first.
// Requires CAP_NET_RAW (root).
package main

import (
	"encoding/binary"
	"flag"
	"fmt"
	"math/rand"
	"net"
	"os"
	"strconv"
	"syscall"
	"time"

	"github.com/hed0rah/ja4-loko/internal/ja4"
	"github.com/hed0rah/ja4-loko/spoof"
)

func main() {
	target := flag.String("target", "", "destination host:port (required)")
	src := flag.String("src", "", "source IP (default: auto-detected route to target)")
	sport := flag.Int("sport", 0, "source port (default: random)")
	profile := flag.String("profile", "ubuntu", "OS JA4T profile to emit (windows|ubuntu|macos)")
	flag.Parse()

	if *target == "" {
		fmt.Fprintln(os.Stderr, "usage: loko-synt -target host:port [-profile ubuntu] [-src IP] [-sport N]")
		os.Exit(2)
	}
	params, ok := spoof.OSProfiles[*profile]
	if !ok {
		fmt.Fprintf(os.Stderr, "unknown profile %q\n", *profile)
		os.Exit(2)
	}

	host, portStr, err := net.SplitHostPort(*target)
	if err != nil {
		fmt.Fprintf(os.Stderr, "bad -target: %v\n", err)
		os.Exit(2)
	}
	dstIP := net.ParseIP(host)
	if dstIP == nil {
		fmt.Fprintf(os.Stderr, "target must be an IP address, got %q\n", host)
		os.Exit(2)
	}
	dport, _ := strconv.Atoi(portStr)
	sp := *sport
	if sp == 0 {
		sp = 1024 + rand.New(rand.NewSource(time.Now().UnixNano())).Intn(60000)
	}

	opts, err := ja4.BuildTCPOptions(params)
	if err != nil {
		fmt.Fprintf(os.Stderr, "build options: %v\n", err)
		os.Exit(1)
	}

	if v4 := dstIP.To4(); v4 != nil {
		srcIP := net.ParseIP(*src).To4()
		if srcIP == nil {
			if srcIP = autoSource(*target); srcIP == nil {
				fmt.Fprintln(os.Stderr, "could not auto-detect source IP; pass -src")
				os.Exit(1)
			}
		}
		pkt := buildSYN(srcIP, v4, uint16(sp), uint16(dport), params.Window, opts)
		if err := sendRaw(pkt, v4); err != nil {
			fmt.Fprintf(os.Stderr, "send: %v\n", err)
			os.Exit(1)
		}
		fmt.Printf("sent SYN %s:%d -> %s:%d (IPv4)\n", srcIP, sp, v4, dport)
	} else {
		// IPv6: send just the TCP segment; the kernel builds the IPv6 header and
		// computes the TCP checksum (via IPV6_CHECKSUM).
		seg := buildTCPSegment(uint16(sp), uint16(dport), params.Window, opts)
		if err := sendRaw6(seg, dstIP.To16()); err != nil {
			fmt.Fprintf(os.Stderr, "send: %v\n", err)
			os.Exit(1)
		}
		fmt.Printf("sent SYN :%d -> [%s]:%d (IPv6)\n", sp, dstIP, dport)
	}
	fmt.Printf("intended JA4T  %s\n", ja4.JA4T(params))
}

// autoSource learns the local IP the kernel would use to reach target by opening an
// unconnected UDP socket (no packets are sent).
func autoSource(target string) net.IP {
	c, err := net.Dial("udp", target)
	if err != nil {
		return nil
	}
	defer c.Close()
	if ua, ok := c.LocalAddr().(*net.UDPAddr); ok {
		return ua.IP.To4()
	}
	return nil
}

// buildSYN assembles an IP+TCP SYN with the given window and option bytes, computing
// both checksums. Fields are laid out in network byte order as Linux expects for an
// IP_HDRINCL raw socket.
func buildSYN(srcIP, dstIP net.IP, sport, dport, window uint16, opts []byte) []byte {
	tcpLen := 20 + len(opts)
	totalLen := 20 + tcpLen

	pkt := make([]byte, totalLen)

	// --- IP header ---
	pkt[0] = 0x45 // version 4, IHL 5
	pkt[1] = 0x00 // DSCP/ECN
	binary.BigEndian.PutUint16(pkt[2:], uint16(totalLen))
	binary.BigEndian.PutUint16(pkt[4:], 0x1337) // id
	binary.BigEndian.PutUint16(pkt[6:], 0x4000) // flags: DF
	pkt[8] = 64                                 // TTL
	pkt[9] = syscall.IPPROTO_TCP
	copy(pkt[12:16], srcIP)
	copy(pkt[16:20], dstIP)
	binary.BigEndian.PutUint16(pkt[10:], checksum(pkt[0:20]))

	// --- TCP header ---
	tcp := pkt[20:]
	copy(tcp, buildTCPSegment(sport, dport, window, opts))
	binary.BigEndian.PutUint16(tcp[16:], tcpChecksum(srcIP, dstIP, tcp[:tcpLen]))

	return pkt
}

// buildTCPSegment builds a bare TCP SYN segment (header + options) with the checksum
// field left zero. IPv4 fills the checksum after; IPv6 lets the kernel compute it.
func buildTCPSegment(sport, dport, window uint16, opts []byte) []byte {
	seg := make([]byte, 20+len(opts))
	binary.BigEndian.PutUint16(seg[0:], sport)
	binary.BigEndian.PutUint16(seg[2:], dport)
	binary.BigEndian.PutUint32(seg[4:], 0x1000) // seq
	seg[12] = byte((20+len(opts))/4) << 4       // data offset
	seg[13] = 0x02                              // SYN
	binary.BigEndian.PutUint16(seg[14:], window)
	copy(seg[20:], opts)
	return seg
}

// tcpChecksum computes the TCP checksum over the IPv4 pseudo-header plus the segment.
func tcpChecksum(srcIP, dstIP net.IP, seg []byte) uint16 {
	pseudo := make([]byte, 12+len(seg))
	copy(pseudo[0:4], srcIP)
	copy(pseudo[4:8], dstIP)
	pseudo[8] = 0
	pseudo[9] = syscall.IPPROTO_TCP
	binary.BigEndian.PutUint16(pseudo[10:], uint16(len(seg)))
	copy(pseudo[12:], seg)
	return checksum(pseudo)
}

// checksum is the standard 16-bit one's-complement Internet checksum.
func checksum(b []byte) uint16 {
	var sum uint32
	for i := 0; i+1 < len(b); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(b[i:]))
	}
	if len(b)%2 == 1 {
		sum += uint32(b[len(b)-1]) << 8
	}
	for sum>>16 != 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return ^uint16(sum)
}

func sendRaw(pkt []byte, dstIP net.IP) error {
	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_RAW, syscall.IPPROTO_TCP)
	if err != nil {
		return fmt.Errorf("socket (need root): %w", err)
	}
	defer syscall.Close(fd)
	if err := syscall.SetsockoptInt(fd, syscall.IPPROTO_IP, syscall.IP_HDRINCL, 1); err != nil {
		return fmt.Errorf("IP_HDRINCL: %w", err)
	}
	var addr syscall.SockaddrInet4
	copy(addr.Addr[:], dstIP)
	return syscall.Sendto(fd, pkt, 0, &addr)
}

// sendRaw6 sends a bare TCP segment over an IPv6 raw socket. IPV6_CHECKSUM tells the
// kernel to compute the TCP checksum (offset 16) over the v6 pseudo-header, and the
// kernel supplies the IPv6 header (source address, hop limit).
func sendRaw6(seg []byte, dstIP net.IP) error {
	fd, err := syscall.Socket(syscall.AF_INET6, syscall.SOCK_RAW, syscall.IPPROTO_TCP)
	if err != nil {
		return fmt.Errorf("socket6 (need root): %w", err)
	}
	defer syscall.Close(fd)
	if err := syscall.SetsockoptInt(fd, syscall.IPPROTO_IPV6, syscall.IPV6_CHECKSUM, 16); err != nil {
		return fmt.Errorf("IPV6_CHECKSUM: %w", err)
	}
	var addr syscall.SockaddrInet6
	copy(addr.Addr[:], dstIP)
	return syscall.Sendto(fd, seg, 0, &addr)
}
