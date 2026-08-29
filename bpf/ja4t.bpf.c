// ja4t.bpf.c - XDP sensor for the transport-layer JA4+ fingerprint (JA4T).
//
// JA4T is computed from the TCP SYN and is invisible to a userspace socket, which
// only ever sees the already-negotiated connection. This XDP program runs at the
// earliest ingress point, parses each inbound SYN's TCP header + options, and
// records the raw JA4T inputs into a BPF map keyed by the peer (src IP + src port).
// The ja4-loko server looks that map up by remote address to attach JA4T to the
// JA4/JA4H it computed in userspace.
//
// JA4T string (assembled in userspace):  <window>_<opt-kinds>_<mss>_<wscale>
//   e.g. 64240_2-4-8-1-3_1460_7
//
// Build:  clang -O2 -g -target bpf -c ja4t.bpf.c -o ja4t.bpf.o
// Attach: the Go loader in loader.go (see bpf/README.md), or:
//   bpftool prog loadall ja4t.bpf.o /sys/fs/bpf/ja4t
//   ip link set dev <iface> xdpgeneric pinned /sys/fs/bpf/ja4t/xdp_ja4t

#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>
#include <linux/if_ether.h>
#include <linux/in.h>
#include <linux/ip.h>
#include <linux/tcp.h>

#define MAX_TCP_OPTS 16

// flow_key identifies the SYN sender. IPv4 only for this first cut; IPv6 is a
// straightforward extension (widen addr to 16 bytes, add an ethertype branch).
struct flow_key {
	__u32 saddr;
	__u16 sport;
	__u16 _pad;
};

// ja4t_rec holds the raw transport fingerprint inputs. The option kinds are stored
// in wire order; userspace joins them with '-' and appends mss/wscale.
struct ja4t_rec {
	__u16 window;
	__u16 mss;
	__u8  wscale;
	__u8  nopts;
	__u8  opts[MAX_TCP_OPTS];
};

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 4096);
	__type(key, struct flow_key);
	__type(value, struct ja4t_rec);
} ja4t_map SEC(".maps");

SEC("xdp")
int xdp_ja4t(struct xdp_md *ctx)
{
	void *data = (void *)(long)ctx->data;
	void *data_end = (void *)(long)ctx->data_end;

	struct ethhdr *eth = data;
	if ((void *)(eth + 1) > data_end)
		return XDP_PASS;
	if (eth->h_proto != bpf_htons(ETH_P_IP))
		return XDP_PASS;

	struct iphdr *ip = (void *)(eth + 1);
	if ((void *)(ip + 1) > data_end)
		return XDP_PASS;
	if (ip->protocol != IPPROTO_TCP)
		return XDP_PASS;

	// honour IP header length (options are rare but must not be assumed away)
	__u32 ihl = ip->ihl * 4;
	if (ihl < sizeof(*ip))
		return XDP_PASS;
	struct tcphdr *tcp = (void *)ip + ihl;
	if ((void *)(tcp + 1) > data_end)
		return XDP_PASS;

	// SYN and not ACK == connection-initiating SYN (the JA4T fingerprint target).
	if (!tcp->syn || tcp->ack)
		return XDP_PASS;

	struct ja4t_rec rec = {};
	rec.window = bpf_ntohs(tcp->window);

	// TCP options live between the fixed 20-byte header and doff*4.
	__u32 doff = tcp->doff * 4;
	if (doff < sizeof(*tcp))
		return XDP_PASS;
	__u8 *opt = (__u8 *)tcp + sizeof(*tcp);
	__u8 *opt_end = (__u8 *)tcp + doff;

	// Bounded option walk to the data-offset boundary. JA4T records EVERY option
	// kind in the option area, INCLUDING End-of-Option-List (0) and the zero padding
	// that follows it: e.g. macOS emits "...-4-0-0". So we do not stop at kind 0; we
	// record it as a single byte and continue to opt_end. The verifier requires every
	// access be range-checked and the loop be bounded; MAX_TCP_OPTS iterations covers
	// the common case (a full 40-byte all-NOP area would exceed the array and is
	// truncated, which is acceptable for a research sensor).
	for (int i = 0; i < MAX_TCP_OPTS; i++) {
		if (opt + 1 > (__u8 *)data_end || opt >= opt_end)
			break;
		__u8 kind = *opt;
		if (rec.nopts < MAX_TCP_OPTS)
			rec.opts[rec.nopts++] = kind;
		if (kind == 0 || kind == 1) { // EOL/padding or NOP: single byte, no length
			opt += 1;
			continue;
		}
		if (opt + 2 > (__u8 *)data_end)
			break;
		__u8 len = *(opt + 1);
		if (len < 2)
			break;
		if (kind == 2 && opt + 4 <= (__u8 *)data_end) { // MSS
			rec.mss = bpf_ntohs(*(__u16 *)(opt + 2));
		} else if (kind == 3 && opt + 3 <= (__u8 *)data_end) { // Window scale
			rec.wscale = *(opt + 2);
		}
		opt += len;
	}

	struct flow_key key = {
		.saddr = ip->saddr,
		.sport = bpf_ntohs(tcp->source),
	};
	bpf_map_update_elem(&ja4t_map, &key, &rec, BPF_ANY);
	return XDP_PASS;
}

char _license[] SEC("license") = "GPL";
