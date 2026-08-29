# spoof/tcp/: forging JA4T with eBPF tc/egress

Everything above the transport layer can be forged from userspace: JA4H by writing
the request yourself, JA4 by handing uTLS a browser profile. JA4T cannot. The SYN's
window size, MSS, SACK/timestamp/window-scale options and, decisively, their **order**
are emitted by the kernel TCP stack from system-wide sysctls, and there is no
per-connection socket option for "send your SYN options in this order".

`ja4t_spoof.bpf.c` takes the one approach that keeps the normal stack intact: let
the kernel build the SYN, then rewrite it on the egress path with a tc classifier.

## What Phase A does (implemented)

Forges the `<window>`, `<mss>` and `<wscale>` fields of JA4T on outbound SYNs from a
target supplied by userspace via `ja4t_target_map` (populated from an OS profile by
`internal/tcspoof`). It rewrites the window and the MSS/window-scale option values in
place, then recomputes the whole TCP checksum: a SYN has no payload, so the sum
covers only the pseudo-header plus the <=60-byte header+options, which is bounded and
verifier-friendly, and avoids the alignment pitfalls of per-field incremental fixups.
Verifier-clean; loads as `SEC("tc")` and attaches via TCX egress.

Measured on loopback (forging the Windows profile):

    baseline   65495_2-4-8-1-3_65495_10     (real host stack)
    forged     64240_2-4-8-1-3_1460_8       (window/mss/wscale = Windows)
    target     64240_2-1-3-1-1-4_1460_8     (full Windows fingerprint)

The values match; the option-kind **order** (`2-4-8-1-3`) still spells Linux. That
residual is the whole point (see below).

## The gradient of difficulty

| JA4T component      | phase | mechanism |
|---------------------|-------|-----------|
| window size         | A | in-place 16-bit rewrite |
| MSS value           | A | in-place 16-bit rewrite inside the MSS option |
| window-scale value  | A | in-place 8-bit rewrite inside the wscale option |
| option **presence** | B | resize the option area with `bpf_skb_change_tail` |
| option **order**    | B | replace the whole option region, resize, recompute both checksums |

Phase A is three field writes. Phase B has to change the packet's length, which is
where the work is.

## What Phase B does (implemented)

Reordering or adding options changes the TCP data offset (`doff`) and the segment
length. The trick that makes it tractable: a SYN has **no payload**, so its options
are the packet's tail. `pass -order` (`loko-tcspoof -order`) switches the rewriter to
Phase B, which:

- resizes the option area with `bpf_skb_change_tail` (grow or shrink the tail),
- re-fetches and re-validates every packet pointer (change_tail invalidates them),
- rewrites `doff` and the IP total-length,
- replaces the whole option region with the target OS template (from the map), and
- recomputes both the IP header checksum and the full TCP checksum from scratch.

It is verifier-clean. Measured, forging Windows from a Linux host:

    baseline  65495_2-4-8-1-3_65495_10
    Phase B   64240_2-1-3-1-1-4_1460_8     (full Windows, option order included)

On the wire the forged SYN reads `win 64240, options [mss 1460,nop,wscale 8,nop,nop,
sackOK]` with a **correct** checksum (tcpdump-verified, not just loopback-accepted),
and the connection completes. So the option order, the single most OS-discriminating
part of JA4T, is forgeable after all. The kernel TCP fingerprint is not unspoofable
ground truth; it just costs an eBPF egress program. See the whitepaper's coherence
section for what that means (the bar moves to timing/JA4L and intra-layer tells).

## Validate against the sensor

Because ja4-loko ships the ingress JA4T sensor (`../../bpf`), you can measure your
own spoof: attach the sensor on the receiving side (or a veth peer), attach this
rewriter on the sending side, initiate a connection, and diff the JA4T the sensor
records against the JA4T of an un-spoofed control connection.

## Real-NIC caveat: TX checksum offload

The checksum arithmetic is correct (tcpdump confirms), but there is an environment
catch. Locally-generated segments reach the tc-egress hook as `CHECKSUM_PARTIAL`: the
kernel has only laid down the pseudo-header sum and expects the NIC to finish it via
TX checksum offload. This program writes the *final* checksum but cannot clear the
skb's offload state from eBPF, so on a NIC with TX offload the hardware adds its sum
on top and emits a corrupt checksum that the peer drops. Loopback and veth do not
verify checksums, which is why the tests pass there. On a real interface, disable TX
offload on the sending path first:

    ethtool -K <iface> tx off

The proper in-eBPF fix (offload-aware `bpf_l4_csum_replace` / resetting the checksum
metadata) is future work.

## Next steps

- Validate Phase B on a real NIC / veth pair with TX offload disabled (per above).
- Forge JA4L: TTL is a trivial egress rewrite, but latency is timing, not a field:
  that is the layer Phase B does *not* reach, and the point where coherence bites.
- Populate the option template from a live sensor capture of a real target host,
  rather than the built-in profiles.
