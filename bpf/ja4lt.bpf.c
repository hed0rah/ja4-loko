// ja4lt.bpf.c - tc clsact sensor for the transport-layer JA4+ members:
// JA4T (client SYN), JA4TS (server SYN-ACK), JA4L (client latency+TTL) and
// JA4LS (server latency+TTL). It supersedes the XDP-only JA4T sensor in
// ja4t.bpf.c, because JA4L needs the SYN-ACK's egress timestamp, which XDP
// ingress cannot see.
//
// Two entry points share one map, keyed by the CLIENT (peer) ip:port:
//   tc_in  (ingress)  SYN     -> JA4T, client TTL, t_syn
//                     ACK     -> JA4L latency = (t_ack - t_synack)/2
//   tc_eg  (egress)   SYNACK  -> JA4TS, server TTL, t_synack,
//                                JA4LS latency = (t_synack - t_syn)/2
//
// latency is microseconds (matching the Zeek reference), TTL is the IPv4 TTL /
// IPv6 hop-limit (same OS-inference: initial 64/128/255 minus hops). IPv4 only
// in this first cut; IPv6 widens the key and adds an ETH_P_IPV6 branch.
//
// Build: clang -O2 -g -target bpf -c ja4lt.bpf.c -o ja4lt.bpf.o

#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>
#include <linux/if_ether.h>
#include <linux/in.h>
#include <linux/ip.h>
#include <linux/ipv6.h>
#include <linux/tcp.h>
#include <linux/pkt_cls.h>

// MAX_TCP_OPTS is how many option kinds are recorded per SYN.
//
// The theoretical maximum is 40: the data offset is 4 bits of 32-bit words, so the
// header is at most 60 bytes and the option area at most 40, all of which could in
// principle be single-byte NOP or End-of-Option-List padding. 40 is not reachable
// here. The option walk advances by a length read from the packet, so the verifier
// tracks a state per (iteration, offset) pair, and on a 6.x/7.x kernel this program
// crosses the one-million instruction ceiling somewhere between 28 and 30 iterations.
// 24 keeps a margin for kernels that account complexity differently, and no real
// stack comes close: a Linux SYN carries 5 options, Windows 6, macOS 9 including its
// trailing EOL padding.
#define MAX_TCP_OPTS 24

// MAX_RTX bounds the recorded SYN-ACK retransmit ladder. Linux gives up after
// tcp_synack_retries sends (5 by default), so eight slots cover the full ladder on
// any stack worth fingerprinting. A power of two so the index can be masked.
#define MAX_RTX 8

struct flow_key {
	__u8  addr[16]; // client address; IPv4 in the first 4 bytes, IPv6 uses all 16
	__u16 port;     // client port
	__u8  is_v6;    // 1 for IPv6: without it a v4 key and a v6 key whose low 12 bytes
	__u8  _pad;     // are zero are the same 20 bytes, and the two clients collide
};

struct ja4lt_rec {
	__u64 t_syn;
	__u64 t_synack; // FIRST SYN-ACK; the retransmit gaps are measured from t_last_sa
	__u64 t_last_sa;
	__u32 lat_c; // client-leg latency, microseconds
	__u32 lat_s; // server-leg latency, microseconds
	__u16 s_rtx[MAX_RTX]; // seconds between successive SYN-ACK sends
	__u16 s_rst;          // seconds from the first SYN-ACK to our RST
	__u8  s_nrtx;
	__u16 c_window;
	__u16 c_mss;
	__u16 s_window;
	__u16 s_mss;
	__u8  c_wscale;
	__u8  c_ttl;
	__u8  c_nopts;
	__u8  s_wscale;
	__u8  s_ttl;
	__u8  s_nopts;
	__u8  flags; // bit0 syn, bit1 synack, bit2 ack, bit3 rst, bit4 reported
	__u8  c_opts[MAX_TCP_OPTS];
	__u8  s_opts[MAX_TCP_OPTS];
};

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 4096);
	__type(key, struct flow_key);
	__type(value, struct ja4lt_rec);
} ja4lt_map SEC(".maps");

// OPT_BUF is the scratch buffer the option area is copied into. It is a power of
// two so every index can be masked instead of branched on, which is what keeps the
// verifier's state search small.
#define OPT_BUF 64

// parse_opts records the TCP option area of a SYN or SYN-ACK: every option kind in
// wire order (JA4T keeps End-of-Option-List and its zero padding rather than
// collapsing them), plus the MSS and window-scale values.
//
// The option bytes are pulled into a stack buffer in one helper call and parsed from
// there. Walking the packet directly means variable-stride pointer arithmetic inside
// a 40-iteration loop, and the verifier's state search explodes: that build hit the
// one-million instruction ceiling. Copy first, then parse a masked local array.
static __always_inline void parse_opts(struct __sk_buff *skb, __u32 tcp_off, __u32 doff,
				       __u16 *mss, __u8 *wscale, __u8 *nopts, __u8 opts[MAX_TCP_OPTS])
{
	*mss = 0;
	*wscale = 0;
	*nopts = 0;

	if (doff <= sizeof(struct tcphdr))
		return;
	__u32 olen = doff - sizeof(struct tcphdr);
	if (olen > MAX_TCP_OPTS)
		olen = MAX_TCP_OPTS;

	__u8 buf[OPT_BUF] = {};
	if (bpf_skb_load_bytes(skb, tcp_off + sizeof(struct tcphdr), buf, olen) < 0)
		return;

	__u8 n = 0;
	__u32 i = 0;
	for (int k = 0; k < MAX_TCP_OPTS; k++) {
		if (i >= olen)
			break;
		__u8 kind = buf[i & (OPT_BUF - 1)];
		if (n < MAX_TCP_OPTS)
			opts[n++] = kind;
		if (kind == 0 || kind == 1) { // EOL padding or NOP: one byte, no length
			i++;
			continue;
		}
		if (i + 1 >= olen)
			break;
		__u8 len = buf[(i + 1) & (OPT_BUF - 1)];
		if (len < 2)
			break;
		if (kind == 2 && i + 3 < olen)
			*mss = ((__u16)buf[(i + 2) & (OPT_BUF - 1)] << 8) | buf[(i + 3) & (OPT_BUF - 1)];
		else if (kind == 3 && i + 2 < olen)
			*wscale = buf[(i + 2) & (OPT_BUF - 1)];
		i += len;
	}
	*nopts = n;
}

// headers parses eth/ip(v4 or v6)/tcp from a skb, filling the client key by direction
// (ingress: client is src; egress: client is dst) and the TTL/hop-limit. IPv6 assumes
// a fixed 40-byte header with no extension headers. Returns 0 on success.
static __always_inline int headers(struct __sk_buff *skb, int egress,
				   struct tcphdr **tcpp, __u32 *tcp_off, __u8 *ttl, struct flow_key *key)
{
	void *data = (void *)(long)skb->data;
	void *data_end = (void *)(long)skb->data_end;
	struct ethhdr *eth = data;
	if ((void *)(eth + 1) > data_end)
		return -1;

	__builtin_memset(key, 0, sizeof(*key));
	struct tcphdr *tcp;

	if (eth->h_proto == bpf_htons(ETH_P_IP)) {
		struct iphdr *ip = (void *)(eth + 1);
		if ((void *)(ip + 1) > data_end)
			return -1;
		if (ip->protocol != IPPROTO_TCP)
			return -1;
		__u32 ihl = ip->ihl * 4;
		if (ihl < sizeof(*ip))
			return -1;
		tcp = (void *)ip + ihl;
		if ((void *)(tcp + 1) > data_end)
			return -1;
		*ttl = ip->ttl;
		__u8 *a = egress ? (__u8 *)&ip->daddr : (__u8 *)&ip->saddr;
		__builtin_memcpy(key->addr, a, 4);
	} else if (eth->h_proto == bpf_htons(ETH_P_IPV6)) {
		struct ipv6hdr *ip6 = (void *)(eth + 1);
		if ((void *)(ip6 + 1) > data_end)
			return -1;
		if (ip6->nexthdr != IPPROTO_TCP) // extension headers not supported
			return -1;
		tcp = (void *)(ip6 + 1);
		if ((void *)(tcp + 1) > data_end)
			return -1;
		*ttl = ip6->hop_limit;
		__u8 *a = egress ? (__u8 *)&ip6->daddr : (__u8 *)&ip6->saddr;
		__builtin_memcpy(key->addr, a, 16);
		key->is_v6 = 1;
	} else {
		return -1;
	}

	key->port = egress ? bpf_ntohs(tcp->dest) : bpf_ntohs(tcp->source);
	*tcpp = tcp;
	*tcp_off = (__u32)((__u8 *)tcp - (__u8 *)data);
	return 0;
}

static __always_inline struct ja4lt_rec *get_rec(struct flow_key *key)
{
	struct ja4lt_rec *rec = bpf_map_lookup_elem(&ja4lt_map, key);
	if (rec)
		return rec;
	struct ja4lt_rec zero = {};
	bpf_map_update_elem(&ja4lt_map, key, &zero, BPF_ANY);
	return bpf_map_lookup_elem(&ja4lt_map, key);
}

static __always_inline void copy_opts(__u8 dst[MAX_TCP_OPTS], __u8 src[MAX_TCP_OPTS])
{
	for (int i = 0; i < MAX_TCP_OPTS; i++)
		dst[i] = src[i];
}

SEC("tc")
int tc_in(struct __sk_buff *skb)
{
	struct tcphdr *tcp;
	struct flow_key key;
	__u32 tcp_off = 0;
	__u8 ttl = 0;
	if (headers(skb, 0, &tcp, &tcp_off, &ttl, &key) < 0)
		return TC_ACT_OK;

	if (tcp->syn && !tcp->ack) {
		// a SYN starts a NEW connection, so build a fresh record rather than folding
		// into whatever is under this key. The map is keyed by (client ip, port) and
		// entries outlive the connection, so a client that reuses a source port would
		// otherwise inherit the previous connection's flags: with the ack bit already
		// set, the new handshake's ACK is ignored and the OLD latency is reported.
		struct ja4lt_rec rec = {};
		__u8 opts[MAX_TCP_OPTS] = {};
		__u16 mss;
		__u8 wscale, nopts;
		parse_opts(skb, tcp_off, tcp->doff * 4, &mss, &wscale, &nopts, opts);
		rec.c_window = bpf_ntohs(tcp->window);
		rec.c_mss = mss;
		rec.c_wscale = wscale;
		rec.c_nopts = nopts;
		copy_opts(rec.c_opts, opts);
		rec.c_ttl = ttl;
		rec.t_syn = bpf_ktime_get_ns();
		rec.flags = 1;
		bpf_map_update_elem(&ja4lt_map, &key, &rec, BPF_ANY);
	} else if (tcp->ack && !tcp->syn) {
		struct ja4lt_rec *rec = bpf_map_lookup_elem(&ja4lt_map, &key);
		if (rec && (rec->flags & 2) && !(rec->flags & 4)) {
			__u64 now = bpf_ktime_get_ns();
			if (now > rec->t_synack)
				rec->lat_c = (__u32)((now - rec->t_synack) / 2000);
			rec->flags |= 4;
		}
	}
	return TC_ACT_OK;
}

SEC("tc")
int tc_eg(struct __sk_buff *skb)
{
	struct tcphdr *tcp;
	struct flow_key key;
	__u32 tcp_off = 0;
	__u8 ttl = 0;
	if (headers(skb, 1, &tcp, &tcp_off, &ttl, &key) < 0)
		return TC_ACT_OK;

	if (tcp->syn && tcp->ack) {
		struct ja4lt_rec *rec = get_rec(&key);
		if (!rec)
			return TC_ACT_OK;

		// a second SYN-ACK for a flow we have already recorded is a retransmit: the
		// client never answered. The gaps between sends are the stack's backoff
		// schedule, and a client that walks away after the SYN is a scanner shape
		// that never reaches TLS at all, so it is the only fingerprint we get.
		if (rec->flags & 2) {
			__u64 now = bpf_ktime_get_ns();
			if (rec->s_nrtx < MAX_RTX && now > rec->t_last_sa)
				rec->s_rtx[rec->s_nrtx & (MAX_RTX - 1)] =
					(__u16)((now - rec->t_last_sa) / 1000000000ULL);
			if (rec->s_nrtx < MAX_RTX)
				rec->s_nrtx++;
			rec->t_last_sa = now;
			return TC_ACT_OK;
		}

		__u8 opts[MAX_TCP_OPTS] = {};
		__u16 mss;
		__u8 wscale, nopts;
		parse_opts(skb, tcp_off, tcp->doff * 4, &mss, &wscale, &nopts, opts);
		rec->s_window = bpf_ntohs(tcp->window);
		rec->s_mss = mss;
		rec->s_wscale = wscale;
		rec->s_nopts = nopts;
		copy_opts(rec->s_opts, opts);
		rec->s_ttl = ttl;
		rec->t_synack = bpf_ktime_get_ns();
		rec->t_last_sa = rec->t_synack;
		if (rec->flags & 1 && rec->t_synack > rec->t_syn)
			rec->lat_s = (__u32)((rec->t_synack - rec->t_syn) / 2000);
		rec->flags |= 2;
	} else if (tcp->rst) {
		// our own RST closing out a handshake the client never completed: the tail of
		// the retransmit ladder. Ignored once the handshake succeeded, where an RST
		// just means an ordinary abortive close.
		//
		// Measured from the LAST SYN-ACK, not the first, so it reads as one more gap
		// in the same sequence: JA4TScan writes the ladder as intervals between
		// successive packets and appends the RST to it as "-R<n>".
		struct ja4lt_rec *rec = bpf_map_lookup_elem(&ja4lt_map, &key);
		if (rec && (rec->flags & 2) && !(rec->flags & 4) && !(rec->flags & 8)) {
			__u64 now = bpf_ktime_get_ns();
			if (now > rec->t_last_sa)
				rec->s_rst = (__u16)((now - rec->t_last_sa) / 1000000000ULL);
			rec->flags |= 8;
		}
	}
	return TC_ACT_OK;
}

char _license[] SEC("license") = "GPL";
