// ja4t_spoof.bpf.c - tc/egress rewriter that forges the transport-layer JA4T of
// our own outbound SYNs. Symmetric counterpart to the ingress JA4T sensor in
// ../../bpf: instead of reading a SYN's fingerprint, we mutate it.
//
// Why eBPF at egress. The TCP options on a SYN (window, MSS, SACK, timestamps,
// window scale, and their ORDER) are chosen by the kernel stack from system-wide
// sysctls, not per-socket knobs. A tc egress hook lets the kernel build a normal
// SYN, then edits it on the wire.
//
// Phase A (this file): rewrite the window and the MSS/window-scale option VALUES in
// place from a target supplied by userspace via ja4t_target_map, then recompute the
// TCP checksum wholesale. A SYN carries no payload, so the checksum covers only the
// pseudo-header plus the (<=60 byte) TCP header+options, small and bounded, which
// makes a full recompute simpler and more robust than per-field incremental fixups
// across misaligned option bytes. This forges the <window>, <mss> and <wscale>
// fields of JA4T. Forging the option-kind ORDER changes the segment length and is
// the Phase B frontier (see README.md).
//
// Build:  clang -O2 -g -target bpf -c ja4t_spoof.bpf.c -o ja4t_spoof.bpf.o
// Attach: internal/tcspoof (Go/cilium), or tc:
//   tc qdisc add dev <iface> clsact
//   tc filter add dev <iface> egress bpf da obj ja4t_spoof.bpf.o sec tc

#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>
#include <linux/if_ether.h>
#include <linux/in.h>
#include <linux/ip.h>
#include <linux/tcp.h>
#include <linux/pkt_cls.h>

#define MAX_TCP_OPTS 16

// ja4t_target is the fingerprint to imprint, populated from userspace (a chosen OS
// profile). opts_len == 0 selects Phase A (rewrite window/mss/wscale values in
// place). opts_len > 0 selects Phase B (replace the entire option region with opts,
// resizing the segment) so the option ORDER can be forged too.
struct ja4t_target {
	__u16 window;
	__u16 mss;
	__u8  wscale;
	__u8  opts_len;
	__u8  opts[40];
};

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct ja4t_target);
} ja4t_target_map SEC(".maps");

SEC("tc")
int tc_ja4t_spoof(struct __sk_buff *skb)
{
	// make the whole (small) SYN linear and writable
	if (bpf_skb_pull_data(skb, skb->len) < 0)
		return TC_ACT_OK;

	void *data = (void *)(long)skb->data;
	void *data_end = (void *)(long)skb->data_end;

	struct ethhdr *eth = data;
	if ((void *)(eth + 1) > data_end)
		return TC_ACT_OK;
	if (eth->h_proto != bpf_htons(ETH_P_IP))
		return TC_ACT_OK;

	struct iphdr *ip = (void *)(eth + 1);
	if ((void *)(ip + 1) > data_end)
		return TC_ACT_OK;
	if (ip->protocol != IPPROTO_TCP)
		return TC_ACT_OK;

	__u32 ihl = ip->ihl * 4;
	if (ihl < sizeof(*ip))
		return TC_ACT_OK;
	struct tcphdr *tcp = (void *)ip + ihl;
	if ((void *)(tcp + 1) > data_end)
		return TC_ACT_OK;
	if (!tcp->syn || tcp->ack)
		return TC_ACT_OK;

	__u32 key = 0;
	struct ja4t_target *t = bpf_map_lookup_elem(&ja4t_target_map, &key);
	if (!t)
		return TC_ACT_OK;

	// ---- Phase B: replace the whole option region (forges option order) ----
	// A SYN carries no payload, so its options are the packet's tail; resizing the
	// tail resizes the option area. Requires no IP options (ihl == 20) to keep the
	// IP-checksum recompute fixed-size.
	if (t->opts_len > 0 && t->opts_len <= 40 && (t->opts_len % 4) == 0 && ihl == sizeof(*ip)) {
		__u32 doff0 = tcp->doff * 4;
		if (doff0 < sizeof(*tcp))
			return TC_ACT_OK;
		__u32 cur_opts = doff0 - sizeof(*tcp);
		int delta = (int)t->opts_len - (int)cur_opts;
		__u32 new_skb_len = (__u32)((int)skb->len + delta);

		if (bpf_skb_change_tail(skb, new_skb_len, 0) < 0)
			return TC_ACT_OK;

		// change_tail invalidates all packet pointers: re-fetch and re-validate.
		data = (void *)(long)skb->data;
		data_end = (void *)(long)skb->data_end;
		eth = data;
		if ((void *)(eth + 1) > data_end)
			return TC_ACT_OK;
		ip = (void *)(eth + 1);
		if ((void *)(ip + 1) > data_end)
			return TC_ACT_OK;
		tcp = (void *)ip + sizeof(*ip);
		if ((void *)(tcp + 1) > data_end)
			return TC_ACT_OK;

		__u32 new_tcp_len = sizeof(*tcp) + t->opts_len;
		tcp->window = bpf_htons(t->window);
		tcp->doff = new_tcp_len / 4;
		ip->tot_len = bpf_htons(sizeof(*ip) + new_tcp_len);

		__u8 *o = (__u8 *)tcp + sizeof(*tcp);
		for (int i = 0; i < 40; i++) {
			if (i >= t->opts_len)
				break;
			if (o + i + 1 > (__u8 *)data_end)
				break;
			o[i] = t->opts[i];
		}

		// IP checksum over the fixed 20-byte header
		ip->check = 0;
		__u32 isum = 0;
		__u8 *ih = (__u8 *)ip;
#pragma unroll
		for (int i = 0; i < 20; i += 2) {
			if (ih + i + 2 > (__u8 *)data_end)
				break;
			isum += ((__u32)ih[i] << 8) | ih[i + 1];
		}
		while (isum >> 16)
			isum = (isum & 0xffff) + (isum >> 16);
		ip->check = bpf_htons((__u16)~isum);

		// TCP checksum over pseudo-header + new segment
		tcp->check = 0;
		__u32 tsum = 0;
		__u8 *bsa = (__u8 *)&ip->saddr;
		__u8 *bda = (__u8 *)&ip->daddr;
		tsum += ((__u32)bsa[0] << 8) | bsa[1];
		tsum += ((__u32)bsa[2] << 8) | bsa[3];
		tsum += ((__u32)bda[0] << 8) | bda[1];
		tsum += ((__u32)bda[2] << 8) | bda[3];
		tsum += IPPROTO_TCP;
		tsum += new_tcp_len;
		__u8 *tp = (__u8 *)tcp;
#pragma unroll
		for (int i = 0; i < 60; i += 2) {
			if ((__u32)(i + 2) > new_tcp_len)
				break;
			if (tp + i + 2 > (__u8 *)data_end)
				break;
			tsum += ((__u32)tp[i] << 8) | tp[i + 1];
		}
		while (tsum >> 16)
			tsum = (tsum & 0xffff) + (tsum >> 16);
		tcp->check = bpf_htons((__u16)~tsum);
		return TC_ACT_OK;
	}

	// ---- Phase A: rewrite window/mss/wscale values in place ----
	tcp->window = bpf_htons(t->window);

	// rewrite MSS and window-scale option values in place (same bounded walk as the
	// sensor); the option kinds/order are left untouched in Phase A.
	__u32 doff = tcp->doff * 4;
	if (doff < sizeof(*tcp))
		return TC_ACT_OK;
	__u8 *opt = (__u8 *)tcp + sizeof(*tcp);
	__u8 *opt_end = (__u8 *)tcp + doff;
	for (int i = 0; i < MAX_TCP_OPTS; i++) {
		if (opt + 1 > (__u8 *)data_end || opt >= opt_end)
			break;
		__u8 kind = *opt;
		if (kind == 0 || kind == 1) {
			opt += 1;
			continue;
		}
		if (opt + 2 > (__u8 *)data_end)
			break;
		__u8 len = *(opt + 1);
		if (len < 2)
			break;
		if (kind == 2 && opt + 4 <= (__u8 *)data_end) { // MSS
			*(opt + 2) = (__u8)(t->mss >> 8);
			*(opt + 3) = (__u8)(t->mss);
		} else if (kind == 3 && opt + 3 <= (__u8 *)data_end) { // window scale
			*(opt + 2) = t->wscale;
		}
		opt += len;
	}

	// recompute the TCP checksum over pseudo-header + segment (SYN => no payload)
	tcp->check = 0;
	__u32 tcp_len = doff;
	__u32 sum = 0;
	__u8 *sa = (__u8 *)&ip->saddr;
	__u8 *da = (__u8 *)&ip->daddr;
	sum += ((__u32)sa[0] << 8) | sa[1];
	sum += ((__u32)sa[2] << 8) | sa[3];
	sum += ((__u32)da[0] << 8) | da[1];
	sum += ((__u32)da[2] << 8) | da[3];
	sum += IPPROTO_TCP;
	sum += tcp_len;

	__u8 *p = (__u8 *)tcp;
#pragma unroll
	for (int i = 0; i < 60; i += 2) {
		if ((__u32)(i + 2) > tcp_len)
			break;
		if (p + i + 2 > (__u8 *)data_end)
			break;
		sum += ((__u32)p[i] << 8) | p[i + 1];
	}
	while (sum >> 16)
		sum = (sum & 0xffff) + (sum >> 16);
	tcp->check = bpf_htons((__u16)~sum);

	return TC_ACT_OK;
}

char _license[] SEC("license") = "GPL";
