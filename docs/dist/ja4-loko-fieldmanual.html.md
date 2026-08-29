<!-- masthead -->

# ja4-loko *Field* Manual

JA4 · JA4H · JA4T · wire-fidelity · uTLS spoof · eBPF sensor · cross-layer coherence

ja4-loko / loko-spoof / loko-synt / loko-tcspoof // fingerprint at the wire, and the limits of faking it // TLS · HTTP · TCP

<!-- sidebar -->

ja4-loko // Field Manual

[01Intro](#intro) [02JA4+ Decoder](#suite) [03The Server](#server) [04Spoof TLS & HTTP](#appspoof) [05eBPF Sensor](#sensor) [06Forge JA4T](#forge) [07Coherence](#coherence) ◎ dial

<!-- nav -->

ja4-loko Field Manual 01 // Intro ◎

<!-- radial dial -->

01

<!-- intro -->

## Fingerprint at the *Wire*

ja4-loko is a research rig for the JA4+ network-fingerprint suite (FoxIO): a server that fingerprints whoever connects to it, a toolkit that forges those fingerprints, and a whitepaper on where forgery breaks down. It is organized around a *spoofability gradient*. Fingerprints get harder to fake as you go down the stack, because control moves from the application to the TLS library to the kernel. [Coherence](#coherence) across all layers is the part almost nothing in the wild gets right.

### What lives where

```
   ┌──────────────────────────────────────────────────────────────────┐
   │  CLIENT                                    ja4-loko SERVER       │
   │                                                                    │
   │  HTTP request  ───────────────────────►  JA4H  app layer      │
   │  TLS ClientHello ───────────────────►  JA4   library layer  │
   │  TCP SYN  ─ ─ ─ ─ ─ ─ ─ ─ ─ ─ ─ ─ ─►  JA4T  kernel layer   │
   │                              ▲                                     │
   │              the SYN is gone by accept() ── only eBPF sees it   │
   └──────────────────────────────────────────────────────────────────┘

     easy to forge  ·  moderate (uTLS)  ·  hard (kernel owns it)
```

**The tools** `ja4-loko` is the server. `loko-spoof` forges JA4H and JA4. `loko-synt` crafts arbitrary JA4T SYNs with a raw socket. `loko-tcspoof` forges JA4T live with eBPF. `scripts/coherence.sh` runs them together and measures the residue. See the [server](#server) to start.

<!-- suite -->

## The JA4+ *Decoder*

Every JA4+ fingerprint is human-readable: a short prefix of decoded fields, then truncated SHA-256 hashes of sorted lists. Sorting is the design choice that matters, and the reason Chrome's 2023 extension-order randomization broke JA3 but not JA4. GREASE values are stripped everywhere. The three below are the ones you read most often; ja4-loko also computes JA4S, JA4X, JA4TS and JA4L/JA4LS.

### JA4: the TLS ClientHello

```
   t 13 d 15 16 h2 _ 8daaf6152771 _ 02713d6af862
   │  │ │  │  │  │      │              │
   │  │ │  │  │  │      │              └ sha256[:12] of sorted extensions + sigalgs
   │  │ │  │  │  │      └ sha256[:12] of sorted cipher suites
   │  │ │  │  │  └ first ALPN value  (h2; 00 = none)
   │  │ │  │  └ extension count  (16, counts SNI + ALPN)
   │  │ │  └ cipher-suite count  (15)
   │  │ └ d = SNI present  (i = none, connecting to an IP)
   │  └ TLS version 1.3  (from supported_versions)
   └ t = TCP  (q = QUIC)

   quirk: SNI + ALPN are COUNTED in the prefix but EXCLUDED from the
   hashed extension list. matched byte-for-byte against FoxIO's pcaps.
```

### JA4H: the HTTP request

```
   ge 11 c n 05 enus _ hashB _ hashC _ hashD
   │  │  │ │ │  │       │       │       │
   │  │  │ │ │  │       │       │       └ sha256[:12] cookie name=value pairs
   │  │  │ │ │  │       │       └ sha256[:12] cookie names
   │  │  │ │ │  │       └ sha256[:12] header names, in order
   │  │  │ │ │  └ first Accept-Language  (en-US → enus; 0000 = none)
   │  │  │ │ └ header count  (excludes Cookie + Referer)
   │  │  │ └ n = no Referer  (r = present)
   │  │  └ c = Cookie present  (n = none)
   │  └ HTTP/1.1  (20 = h2, 30 = h3)
   └ method  GET (first two chars, lowercased)
```

### JA4T: the TCP SYN

```
   64240 _ 2-1-3-1-1-4 _ 1460 _ 8
   │       │             │      │
   │       │             │      └ window scale  (option 3 value)
   │       │             └ MSS  (option 2 value)
   │       └ TCP option kinds, in wire order
   │         2=MSS 4=SACK-perm 8=timestamps 1=NOP 3=wscale 0=EOL/pad
   └ TCP window size

   the option ORDER is the OS tell. this reads as Windows:
   windows 64240_2-1-3-1-1-4_1460_8   ubuntu 65535_2-4-8-1-3_1460_8
   macos   65535_2-1-3-1-1-8-4-0-0_1460_6
```

**Only JA4 is fully open** JA4 (TLS) is BSD-3-clause. JA4S/JA4H/JA4T/JA4X/JA4SSH and the rest are FoxIO License 1.1: fine for research and internal use, not for monetization.

<!-- server -->

## The *Server*

The server sits on a port, serves an HTML page that echoes your own fingerprints, and logs one JSON line per connection. The subtle part is fidelity: computing JA4 from a TLS library's parsed `ClientHelloInfo` is wrong, because the library strips GREASE, hides extension order, and drops extensions it does not model. ja4-loko peeks the raw ClientHello off the socket, parses it itself, then replays the untouched bytes into the standard stack.

### Peek and replay

```
   TCP conn
      │
      ▼
   ┌──────────────┐   raw ClientHello bytes   ┌──────────────────┐
   │ peek record  ├──────────────────────────►│ parse + compute  │
   │ (buffer it)  │                          │ JA4 from wire    │
   └──────┬───────┘                          └──────────────────┘
      │ replay the exact bytes
      ▼
   ┌──────────────┐   handshake ok   ┌──────────────────┐
   │ crypto/tls   ├─────────────────►│ read HTTP head   │
   │ (untouched)  │  ordered, raw    │ compute JA4H     │
   └──────────────┘                  └──────────────────┘
```

```
shell# JA4 + JA4H
go run ./cmd/ja4-loko -addr :8443

# + live JA4T from the eBPF sensor (root)
sudo go run ./cmd/ja4-loko -addr 127.0.0.1:8443 -iface lo

# read your own fingerprint
curl -sk https://127.0.0.1:8443/json | jq
```

**ja4\_r** The `/json` response includes `ja4_r`, the raw un-hashed JA4: the full sorted cipher and extension lists before hashing, so you can see exactly what the two hashes cover.

<!-- appspoof -->

## Spoof *TLS* & HTTP

The two upper layers bend to the client. JA4H is trivial: the client fully controls its request, so emitting any target is a matter of writing headers in the right order. JA4 needs uTLS to forge the ClientHello, because stock `crypto/tls` emits exactly one shape. Both are confirmed by reading the fingerprint back off the server.

### JA4 gradient: one library, six masks

```
loko-spoof -tls all# dial as stock Go, then as each browser
go-stock   t13d141000_cbb2034c60b8_e7c285222651  ← every Go program
chrome     t13d1516h2_8daaf6152771_02713d6af862  ← matches FoxIO's Chrome
firefox    t13d1715h2_5b57614c22b0_5c2c66f702b0
safari     t13d2014h2_a09f3c656075_14788d8d241b
ios        t13d2613h2_2802a3db6c62_845d286b0d67
edge       t13d1515h2_8daaf6152771_de4a06bb82e3
```

| layer          | who controls it   | tool                    | cost     |
| -------------- | ----------------- | ----------------------- | -------- |
| JA4H           | the client, fully | ordered header profiles | trivial  |
| JA4            | the TLS library   | uTLS ClientHelloID      | moderate |
| [JA4T](#forge) | the kernel        | raw socket / eBPF       | hard     |

```
shellgo run ./cmd/loko-spoof -target 127.0.0.1:8443 -profile chrome  # JA4H
go run ./cmd/loko-spoof -target 127.0.0.1:8443 -tls chrome     # JA4
```

**Why JA4 is matchable** JA4 sorts its cipher and extension lists, so to match a target you need the right SET, not the right order (unlike JA3). uTLS reproduces the SET, and the forged Chrome JA4 lands on FoxIO's published value exactly.

<!-- sensor -->

## The eBPF *Sensor*

JA4 and JA4H come from data the process can see. The transport members cannot: by the time `accept()` returns, the kernel has completed the handshake and discarded the packet that carries them, the SYN. A tc/clsact program reads it on the way in and stashes the fields in a map keyed by the client, which the server looks up by remote address. It sits on egress as well, because JA4L is measured against the SYN-ACK's send timestamp and an ingress-only hook never sees it.

### Both directions, one map

```
   client SYN       ──► ╔═══════════════╗ ──► JA4T, client TTL, t_syn
   win·opts·mss·ws      ║   tc/clsact   ║
   handshake ACK    ──► ║    ingress    ║ ──► JA4L = (ack - synack)/2
                        ╚═══════╤═══════╝
                                │
                        ┌───────▼──────────────┐
                        │ ja4lt_map            │ ──► server, by RemoteAddr
                        │ key = client ip:port │
                        └───────▲──────────────┘
                                │
                        ╔═══════╧═══════╗
   our SYN-ACK      ──► ║   tc/clsact   ║ ──► JA4TS, JA4LS, retransmit
   our RST          ──► ║    egress     ║     ladder, RST delay
                        ╚═══════════════╝
```

```
shell# the server loads and attaches it for you (root, kernel 6.6+ for TCX)
sudo go run ./cmd/ja4-loko -addr :8443 -iface eth0

# check a change against the verifier without attaching it to anything
cd bpf && make
sudo bpftool prog loadall ja4lt.bpf.o /sys/fs/bpf/ja4lt_check
sudo rm -rf /sys/fs/bpf/ja4lt_check
```

**Observe-only** Every path returns `TC_ACT_OK`: the programs read packets and never drop, redirect or modify them, so attaching in front of a live listener cannot break it. The Go loader embeds the compiled object via `bpf2go`, so a plain `go build` needs no clang.

**What only the sensor sees** A client that sends a SYN and never answers the SYN-ACK produces no connection, no TLS and no log line anywhere above the transport layer. The sensor keeps the flow anyway and reports it as `event=abandoned_handshake`, carrying the client's JA4T and our own retransmit ladder in JA4TS: `65160_2-4-8-1-3_1460_10_1-2-4-8`, seconds between SYN-ACK sends, with `-R<n>` on a RST.

<!-- forge -->

## Forge *JA4T*

The kernel owns the SYN's options, and there is no per-connection socket knob for them. Two ways in: craft the whole SYN in userspace with a raw socket, or rewrite the kernel's SYN on the egress path with eBPF. The crafter gives perfect control for generating any JA4T; the tc rewriter forges live traffic.

### Egress rewrite: Phase A

```
   kernel builds a normal SYN
        │
        ▼
   ╔════════════════════╗   target from map
   ║ tc egress hook      ║   {window, mss, wscale}
   ║                    ║
   ║ rewrite window      ║──► 64240
   ║ rewrite MSS value   ║──► 1460
   ║ rewrite wscale      ║──► 8
   ║ recompute TCP csum  ║   (SYN has no payload: small, bounded)
   ╚═════════╤══════════╝
             ▼
   SYN on the wire, values forged  ·  option ORDER unchanged = Phase B
```

```
shell# craft any JA4T with a raw socket (no kernel-stack limits)
sudo go run ./cmd/loko-synt -target 127.0.0.1:8443 -profile windows

# forge JA4T live on every outbound SYN (stays running)
sudo go run ./cmd/loko-tcspoof -iface lo -profile windows
```

**Phase A forges values, not order** Phase A rewrites the window, MSS and wscale in place, which leaves the option order still spelling the real OS. That residue is what Phase B removes.

### Egress rewrite: Phase B

Changing which options appear, or the order they appear in, changes the TCP data offset and the segment length. That needs a packet resize, and what makes it tractable is that a SYN has no payload: its options are the packet's tail. `-order` switches the rewriter to Phase B, which resizes the option area with `bpf_skb_change_tail`, re-validates every pointer the resize invalidated, rewrites `doff` and the IP total length, writes the target OS's whole option template from the map, and recomputes both checksums from scratch.

```
   baseline  65495_2-4-8-1-3_65495_10     real Linux host
   Phase A   64240_2-4-8-1-3_1460_8       values forged, order leaks
   Phase B   64240_2-1-3-1-1-4_1460_8     full Windows, order included
   target    64240_2-1-3-1-1-4_1460_8

   on the wire: win 64240, options [mss 1460,nop,wscale 8,nop,nop,sackOK],
   checksum correct per tcpdump, and the connection completes.
```

```
shellsudo go run ./cmd/loko-tcspoof -iface lo -profile windows -order
```

**TX checksum offload** The checksum arithmetic is correct and tcpdump agrees, but locally-generated segments reach tc egress as `CHECKSUM_PARTIAL`: the kernel has laid down only the pseudo-header sum and expects the NIC to finish it. This program writes the final checksum and cannot clear that offload state from eBPF, so on a NIC with TX offload the hardware adds its own sum on top and the peer drops the packet. Loopback and veth skip checksum validation, which is why tests pass there. On a real interface run `ethtool -K <iface> tx off` first.

<!-- coherence -->

## Cross-layer *Coherence*

Any single fingerprint is forgeable. The defender's advantage is coherence: a spoofed client has to satisfy every layer at once and keep them consistent with the OS and library it claims to be. Different components build those layers (app, TLS library, kernel) and a spoofing toolkit drives them independently, so the seams are measurable.

### Measured: Chrome JA4 + Windows JA4T, Phase A

```
   claimed:  TLS = chrome     TCP target = windows

   JA4   t13d1516h2_8daaf6152771_02713d6af862   → Chrome, exactly

   JA4T  observed 64240 _ 2-4-8-1-3 _ 1460 _ 8
         target   64240 _ 2-1-3-1-1-4 _ 1460 _ 8
                  forged   LEAK        forged  forged

   VERDICT: INCOHERENT. window/MSS/wscale forged to Windows, but the
   option order 2-4-8-1-3 still spells Linux. a defender correlating
   layers catches a Linux box wearing two masks.
```

**What the literature actually shows** Read the headline numbers carefully. The AUC 0.998 usually quoted for JA4 was measured over JA4DB, a fingerprint catalog rather than traffic, on a random row split, with the label derived from a field that is also fed in as an input: it prices a lookup table, not a detector. The 0.454 from Fayolle et al. is a 14-class tool-attribution score, not bot versus human, and it is low for the interesting reason: local browser-driving agents ride a real Chrome and share its JA4 exactly. What does hold up is the cross-layer direction. nDPI already ships the hash `SHA256(OS-fingerprint, JA4)`, and uTLS's own CVEs are cases where its Chrome parrot was detectably unlike real Chrome in ways JA4 itself cannot see.

```
shellsudo scripts/coherence.sh chrome windows
```

**Scope** For authorized security research, testing your own infrastructure, and defensive measurement only. Do not point the spoofing tools at systems you are not authorized to test.

<!-- /container -->

JA4-LOKO FIELD MANUAL // FINGERPRINT AT THE WIRE // TLS · HTTP · TCP [FoxIO-LLC/ja4](https://github.com/FoxIO-LLC/ja4)

// intro · decoder · server · spoof · sensor · forge ja4t · coherence //
