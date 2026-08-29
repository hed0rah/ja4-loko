# JA4+ Spoofing and Cross-Layer Coherence

### A technical study of forging and detecting network fingerprints, with a working sensor and spoofer

*Draft. Part of the ja4-loko research project. For authorized security research and
testing only.*

---

## Abstract

JA4+ is a suite of network fingerprints published by FoxIO that identifies a client
or server by the shape of its traffic at several layers: the TLS ClientHello, the
HTTP request, the TCP SYN, connection latency, and X.509 certificates. It has moved
quickly from a threat-hunting curiosity into production bot-management and
threat-intelligence pipelines. This paper examines JA4+ from the adversary's side:
what it actually hashes, which members can be forged and at what cost, and why
forging any single fingerprint is far easier than forging a whole client so that its
fingerprints remain mutually consistent. We argue that the defender's real advantage
is not any one fingerprint but **cross-layer coherence**: the requirement that a
spoofed client's TLS, HTTP and TCP fingerprints all agree with each other and with
the OS and library they claim to come from. We support the argument with a working
implementation: a server that computes JA4 and JA4H from raw wire data, an eBPF
tc/clsact sensor that recovers the transport-layer members userspace cannot see
(JA4T, JA4TS, JA4L, JA4LS), and an eBPF tc/egress rewriter that forges JA4T. JA4 output is validated byte-for-byte
against FoxIO's reference vectors.

---

## 1. The JA4+ suite

JA4+ fingerprints are deliberately human-readable: a short prefix of decoded fields
followed by truncated SHA-256 hashes of sorted lists. The sorting is the key design
choice and is discussed in §4. The members:

| Member       | Layer / source                    | Fingerprints                                   | License      |
|--------------|-----------------------------------|------------------------------------------------|--------------|
| **JA4**      | TLS ClientHello                   | the connecting client's TLS library            | BSD 3-Clause |
| **JA4S**     | TLS ServerHello                   | the server's TLS stack + selected params       | FoxIO 1.1    |
| **JA4H**     | HTTP request                      | the HTTP client (method, headers, cookies)     | FoxIO 1.1    |
| **JA4L / JA4LS** | packet timing + TTL           | latency / hop distance, client and server      | FoxIO 1.1    |
| **JA4X**     | X.509 certificate                 | the certificate issuer/subject structure       | FoxIO 1.1    |
| **JA4T / JA4TS** | TCP SYN / SYN-ACK options     | the client / server OS TCP stack               | FoxIO 1.1    |
| **JA4SSH**   | SSH packet-size cadence           | SSH client/server + session activity           | FoxIO 1.1    |
| **JA4TScan** | active TCP/TLS probe responses    | a scanned service's stack                      | FoxIO 1.1    |

Only JA4 itself is BSD-licensed; the rest fall under the FoxIO License 1.1, which
permits internal, research and academic use but restricts monetization. A research
tool like ja4-loko is squarely inside the permitted set.

### 1.1 JA4 (TLS client), precisely

JA4 has the form `a_b_c`:

- **a** = `<proto><tlsver><sni><cipher_count><ext_count><alpn>`, e.g. `t13d1516h2`:
  transport (`t`/`q`), TLS version from `supported_versions`, `d`/`i` for SNI
  present/absent, 2-digit cipher count, 2-digit extension count, and the first+last
  character of the first ALPN value.
- **b** = first 12 hex of SHA-256 over the **sorted** cipher list (GREASE removed).
- **c** = first 12 hex of SHA-256 over the **sorted** extension list (GREASE, SNI and
  ALPN removed) joined with the signature-algorithm list **in wire order**.

A subtlety that any correct implementation must get right, and that ja4-loko's tests
pin against FoxIO's `tls12.pcap` vector: SNI and ALPN are **counted** in the
extension count in `a` but **excluded** from the hashed extension list in `c`. In
that vector the count is 15 while the hashed list holds 13: the difference is
exactly SNI + ALPN.

---

## 2. Fidelity requires wire access

A tempting shortcut is to compute JA4 from the parsed structures a TLS library hands
you (in Go, `tls.ClientHelloInfo`). This is **lossy and produces wrong JA4s**:

1. Go strips GREASE values before you see them, so counts and lists are off.
2. `ClientHelloInfo` exposes only the extensions Go parses, not the full set the
   client sent, and gives no reliable extension ordering.
3. Fields Go does not model are simply gone.

ja4-loko therefore peeks the raw ClientHello bytes off the socket, parses the record
itself, computes JA4, and only then replays the untouched bytes into the standard
TLS stack for the real handshake. This is the difference between fingerprinting the
*client* and fingerprinting *your own library's view of the client*. It is also why
an honest fingerprinting deployment must sit at the wire (a proxy, a sensor, an eBPF
hook) rather than inside an application framework.

The same argument applies to JA4H: HTTP header **order and casing** feed the JA4H_b
hash, and any framework that normalizes headers into a map (again, Go's `net/http`)
destroys the signal. ja4-loko reads the request head directly, for both HTTP/1.1 (line
framing) and HTTP/2 (frame + HPACK parsing, pseudo-headers excluded, version `20`).

QUIC pushes "at the wire" to its logical end: the ClientHello is no longer in the
clear at all. It rides inside the encrypted QUIC Initial packet's CRYPTO frames. But
the Initial is protected with keys derived (RFC 9001) from the *Destination Connection
ID*, which travels in the clear, so any observer can compute the keys, remove header
protection, AEAD-decrypt the payload, reassemble the CRYPTO frames, and recover the
ClientHello. ja4-loko does exactly that and produces the JA4 `q` fingerprint; against
FoxIO's QUIC pcaps it yields `q13d0310h3_55b375c5d22e_cd85d2d88918`, byte-for-byte
their published value. The lesson is that "encrypted transport" does not mean
"unfingerprintable handshake": QUIC's own key schedule hands the ClientHello to anyone
watching the first packet.

---

## 3. The spoofability gradient

Not all fingerprints are equally forgeable. The cost rises sharply as you descend
the stack, because control moves from the application, to the library, to the kernel.

**JA4H (HTTP): trivial.** The client fully controls its request: method, header
names, their order, cookies, Accept-Language. Emitting any target JA4H is a matter of
writing bytes in the right order. ja4-loko's `loko-spoof` does this today with zero
dependencies and confirms three distinct browser JA4Hs against the server while the
TLS fingerprint underneath stays fixed.

**JA4 (TLS): moderate.** The ClientHello is built by the TLS library, and a stock
library emits exactly one shape. Forging an arbitrary JA4 means driving the cipher,
extension, curve, signature-algorithm and key-share sets. The mature tool is uTLS,
whose `ClientHelloID`s reproduce specific browser builds. Two properties make this
*more* tractable than JA3 was (see §4): JA4 sorts its lists, so you need the right
*set*, not the right order.

**JA4T (TCP): hard.** The SYN's window, MSS, and option layout are chosen by the
kernel from system-wide sysctls, with no per-connection socket control. The options
you have are: build raw packets and reimplement the handshake, or rewrite the SYN on
the egress path with eBPF. ja4-loko takes the second route (§5).

**Cross-layer coherence: very hard, and the real subject of this paper (§6).**

---

## 4. Why JA4 sorts, and what it did to evasion

JA3, JA4's predecessor, hashed the cipher and extension lists **in wire order**. In
2023 Chrome began randomizing the order of its TLS extensions on every connection
(building on the earlier GREASE mechanism, RFC 8701). Overnight, every Chrome
instance produced a different JA3, and JA3-based blocklists lost their meaning for
the single most common client on the internet.

JA4 responds by **sorting** the cipher and extension lists before hashing. Randomized
order collapses back to one fingerprint. This has a two-edged consequence for an
adversary:

- It is *easier* to deliberately match a target JA4, because you only need to
  reproduce the set of values, not their exact sequence.
- It is *harder* to accidentally diverge, which means a randomizing client no longer
  hides in noise: it presents a stable JA4 again.

The lesson generalizes: fingerprint designs that canonicalize (sort, bucket, drop
volatile fields) trade fine-grained resolution for resilience against cheap
randomization. JA4T's most discriminating feature, TCP option **order**, is
deliberately *not* sorted, because there it is the OS stack, not an evading client,
that fixes the order, and order is exactly what separates operating systems.

---

## 5. eBPF as both microscope and forge

The transport layer is where ja4-loko does something less common in public tooling:
it uses eBPF symmetrically, to both **read** and **write** the JA4T.

**Sensor (tc clsact, both directions).** `bpf/ja4lt.bpf.c` attaches to ingress and
egress and captures all four transport members keyed by the peer: JA4T from the client
SYN (window / options / MSS / window-scale), JA4TS from our SYN-ACK, and JA4L / JA4LS
from the handshake timing (`(ack-synack)/2` and `(synack-syn)/2`, microseconds) plus
the TTL / IPv6 hop-limit. The userspace server looks the record up by `RemoteAddr()`
and attaches them to the JA4/JA4H it already computed. These are *structurally
invisible* to any socket-based server, because the SYN is consumed by the kernel before
`accept()` returns. It is dual-stack (IPv4 and IPv6, hop-limit in the same TTL role)
and observe-only (`TC_ACT_OK`), so it is safe in front of a live listener. Two honest
caveats: at an endpoint the `/2` halving makes JA4L a real client-distance estimate but
makes JA4LS essentially our own SYN-processing time rather than network latency, and
the IPv6 path handles a plain `IPv6 / TCP` packet only, skipping anything that arrives
behind an extension-header chain.

The same hook sees something no layer above it can. A client that sends a SYN and
never answers the SYN-ACK opens no connection, negotiates no TLS and issues no
request, so it leaves no record anywhere in the stack above the transport layer. The
sensor keeps the flow regardless: the client's JA4T from its SYN, and our own SYN-ACK
retransmit ladder as the measure of how long it stayed gone, rendered as the trailing
JA4TS section that FoxIO's JA4TScan defines (`..._1-2-4-8`, seconds between sends,
with `-R<n>` on a reset). For a host scanner that half-opens and walks away, this is
the only fingerprint on offer, and it costs the scanner nothing to produce.

**Forge (tc egress).** `spoof/tcp/ja4t_spoof.bpf.c` attaches at egress and rewrites
our own outbound SYNs. Phase A rewrites the window and the MSS/window-scale option
values in place. Phase B goes further and forges the option **order**: long assumed
to be the hard, maybe impractical case, because a different option set changes the
segment length. The key observation is that a SYN carries no payload, so its options
are the packet's tail: `bpf_skb_change_tail` resizes the option area directly, after
which the program rewrites `doff` and the IP length, replaces the option region with
a target template, and recomputes both checksums. It works. Rewriting a Linux SYN
(`2-4-8-1-3`, 20 option bytes) into a Windows one (`2-1-3-1-1-4`, 12 bytes) produces,
on the wire, `win 64240, options [mss 1460,nop,wscale 8,nop,nop,sackOK]` with a
*correct* checksum, and the connection completes. Both programs pass the verifier.

The consequence is worth stating plainly: with an eBPF egress hook, **the TCP
fingerprint is fully forgeable**, option order included: the kernel stack is not the
unspoofable ground truth it is often assumed to be. That does not dissolve the
coherence argument; it relocates it (below).

The symmetry matters: the sensor is the oracle that measures whether the forge
worked. Attach the sensor on one side and the rewriter on the other, and you can
quantify exactly how close a spoofed JA4T gets to its target, and where it still
leaks.

---

## 6. Cross-layer coherence: the defender's real advantage

Here is the central claim. An adversary who wants to impersonate, say, "Chrome on
Windows" must satisfy **all** of the following at once:

- JA4 matching that Chrome build's TLS ClientHello,
- JA4H matching Chrome's HTTP request shape (h2 frame settings, header order),
- JA4T matching the Windows TCP stack's SYN options and order,
- JA4L / TTL consistent with a plausible network path,
- and every one of these consistent **with each other** and with the claimed OS.

Each fingerprint is forgeable in isolation. Coherence across them is not, because the
layers are produced by different components (application, TLS library, kernel) and
a spoofing toolkit typically controls them independently and imperfectly:

- uTLS gives you Chrome's **JA4**, but the packets still leave a Linux box, so the
  **JA4T** says Linux. TLS says Chrome/Windows, TCP says Linux. **Incoherent.**
- A JA4T egress rewriter that edits option *values* but cannot *reorder* them matches
  the window and MSS while the option layout still spells the real OS. **Partially
  incoherent, and measurably so.**
- curl-impersonate reproduces a browser's **JA4** and **JA4H** but runs over libcurl's
  connection behavior and the host kernel's stack; timing (**JA4L**) and transport
  (**JA4T**) can betray it.

The defensive program that follows is not "collect a better fingerprint" but
"correlate the fingerprints you have and alert on **disagreement**." A client whose
TLS says Chrome-120-on-Windows while its SYN says Linux 6.x is not a real Chrome user;
it is a tool wearing a Chrome mask. This is a far stronger signal than any single
hash, because closing it requires the adversary to forge every layer *and* keep them
mutually consistent, which per §3 and §5 ranges from hard to unsolved.

ja4-loko is built to study exactly this: it collects JA4, JA4H and JA4T for the same
connection and is the natural place to prototype coherence checks and to measure how
much residue a given spoofing technique leaves.

### 6.1 The evidence is already in the literature

The published results support the coherence thesis, but two of the numbers most
often quoted for JA4 do not say what they are usually taken to say.

- **JA4 alone separates library clients cleanly and cannot separate browser-driven
  ones at all.** Jarad & Bicakci (arXiv:2602.09606) report AUC 0.998, measured over
  JA4DB, a fingerprint *catalog* rather than traffic, on a random row split, with the
  label derived from an `application` field that is also fed in as a feature. What
  that prices is a lookup table, which `internal/intel` does with no model at all.
  Fayolle et al. (arXiv:2606.30119) report 0.454 for JA4, but that is 14-class tool
  attribution rather than bot versus human, and it is low for the reason that matters
  here: their local agents drive a real Chrome and inherit its ClientHello, with only
  21 distinct JA4 values across every tool tested. Their JS browser layer alone
  reaches 0.931 and the combined stack is near perfect, and they note that stealth
  modes left JA4 unchanged while raising detectability elsewhere. Strip the misreadings
  and what survives is the thesis: a single fingerprint's power collapses exactly
  where the adversary borrows a real stack.

- **uTLS's own CVEs are coherence failures.** CVE-2026-27017 and CVE-2026-26995 are
  not memory bugs; they are cases where uTLS's Chrome parrot is *detectably unlike
  real Chrome* (a GREASE-ECH ciphersuite chosen randomly where Chrome ties it to a
  hardware-AES preference; a padding extension omitted for a build that should have
  it). Critically, both violations are invisible to JA4 itself (GREASE and ECH are
  not JA4 inputs), which proves the detection surface is strictly larger than any
  hash summarizing it. The evader can match the fingerprint and still be caught by
  the internal inconsistencies the fingerprint discards.

- **The cross-layer hash already exists in production.** nDPI computes
  `SHA256(<OS/TCP fingerprint>, <JA4>)` and states outright that a single-fingerprint
  JA4 "leads to too many false positives." That is the coherence check, shipped. What
  is still missing publicly is measurement: how much residue each spoofing technique
  leaves, per layer. That gap is ja4-loko's remit.

### 6.2 Measured: forging JA4 and JA4T together leaves a residue

ja4-loko's `scripts/coherence.sh` forges both layers at once, a uTLS Chrome
ClientHello (JA4) and the eBPF egress rewriter aimed at the Windows profile (JA4T),
against the server and its sensor, then reports what the receiver actually sees:

    claimed:   TLS = chrome        TCP target = windows
    JA4  (TLS)   t13d1516h2_8daaf6152771_02713d6af862   -> Chrome, exactly
    JA4T (TCP)   observed 64240_2-4-8-1-3_1460_8
                 target   64240_2-1-3-1-1-4_1460_8
      window     forged  64240 vs 64240
      opt order  LEAK    2-4-8-1-3 vs 2-1-3-1-1-4
      mss        forged  1460 vs 1460
      wscale     forged  8 vs 8

Three of the four JA4T fields are forged perfectly; the fourth, the TCP option
**order**, still spells the real Linux stack, because a value-only in-place rewrite
(Phase A) cannot change the option count without resizing the segment. So a Phase A
client that presents a flawless Chrome JA4 and near-perfect Windows JA4T is still
betrayed, at the single most OS-discriminating field, as a Linux box wearing two
masks.

Phase B closes even that gap. With the segment-resizing egress rewriter (§5) the same
run produces a JA4T of `64240_2-1-3-1-1-4_1460_8` (the complete Windows fingerprint,
option order included) and the coherence check that caught the Phase A spoof now
passes. Every fingerprint we collect agrees on "Chrome on Windows."

This is the honest and more interesting conclusion. Cross-layer coherence is not a
wall; it is a **cost curve**. JA4H costs nothing, JA4 costs a uTLS profile, JA4T costs
an eBPF egress program, and each layer you add multiplies the effort to keep them
consistent. A defender is not looking for the one fingerprint an adversary cannot
forge (there may be none) but for the layer the adversary *did not bother* to
forge, or could not forge *coherently in real time*. And the bar keeps rising past the
fingerprints ja4-loko collects today: JA4L latency and TTL are not fields you rewrite
but physics you would have to simulate; the uTLS CVEs (§6.1) show intra-ClientHello
tells that survive a matching JA4; and a genuinely coherent "Windows" host would have
to be wrong about nothing, at every layer, at once. ja4-loko's contribution is to make
that curve measurable: to show exactly which bits each technique buys, and what the
next unforged bit costs.

---

## 7. JA4 in the wild: measuring and tracking botnets

Fingerprinting earns its keep against automated clients that cannot easily change
what their libraries emit. Because a botnet's implants and its C2 share a TLS/TCP
stack and configuration, they share a fingerprint, and one hash can cluster a
campaign. This is well established for JA3/JA3S against C2 frameworks. What is
striking, and directly relevant to a "bleeding edge" project, is how **thin the
public JA4-specific botnet record still is**. The honest state of the landscape:

**Deployment is real, published clustering is sparse.** JA4 (the TLS member) has
been adopted into mainstream bot management: Cloudflare added JA4 and "JA4 Signals"
to its bot-management and rules engine (Cloudflare, 2024-08-12), and Akamai, AWS and
others expose JA4 (TLS) as a signal. Analysis stacks (Zeek, Suricata, Wireshark)
ship JA4+ support. But the vendor material is overwhelmingly **JA4 TLS only**; public
case studies that pivot on JA4H, JA4T or JA4SSH to track a named botnet are rare, and
several third-party "JA4 databases" on the open web are AI-generated and unreliable
(e.g. threatrelay.com pages should be disregarded).

The concrete signatures that do exist illustrate why one hash is never enough. FoxIO's
`ja4plus-mapping.csv` gives, for example, Sliver's agent JA4 as
`t13d190900_9dc949149365_97f8aa674fd9`, but that middle hash `9dc949149365` is
**shared with Evilginx and generic Go TLS**, because it fingerprints the Go stack, not
Sliver. Separation requires the server-side JA4S or the certificate-generation JA4X
(Sliver/Havoc C2 servers share JA4X `000000000000_4f24da86fad6_bf0f0589fc03`). This is
the same ambiguity ja4-loko's own `-tls all` demo makes visible: every Go program,
Sliver included, presents the identical stock fingerprint `t13d...cbb2034c60b8...`. It
runs deeper than the client hello: ja4-loko's server self-fingerprints, and its JA4S
`t130200_1301_a56c5b993250` is **byte-identical to FoxIO's published Sliver C2 JA4S**,
because both are Go `crypto/tls` servers; its JA4X issuer/subject hash `7022c563de38`
likewise collides with published Async/Quasar/BitRAT certs sharing a CN-only self-signed
structure. The detection value is not in the hash; it is in the combination. (Historical JA3 made the
point more bluntly: the beacon JA3 `72a589da586844d7f0818ce684948eea` is *shared* by
Cobalt Strike and Meterpreter (both use the Windows socket), and two separate
public feeds even disagree on whether `4d7a28d6...` is Emotet or Tofsee.)

**Mirai and IoT botnets: no published JA4 fingerprint exists.** Despite Mirai being
the canonical IoT-botnet example, there is no public JA4/JA4T/JA4S value for Mirai or
any variant, and FoxIO's own `ja4plus-mapping.csv` contains zero IoT-botnet entries.
The classic Mirai network signature, the SYN sequence number equal to the
destination IP, is a hand-written rule, **not** a JA4T, and the two are frequently
conflated. This is a genuine gap: the JA4T of a Mirai SYN, or the JA4SSH of its
telnet/SSH brute-force loginscan, does not appear to be published anywhere. It is a
concrete, measurable research target for a rig like ja4-loko.

**The one genuine multi-layer botnet clustering** located is GreyNoise's July 2025
scraper-botnet analysis, which used **JA4H + JA4T together** to cluster a distributed
scraper (a `Hello-World/1.0` user agent, activity around 2025-07-09). The method is
documented; the concrete fingerprint values were withheld. That JA4H+JA4T pairing is
exactly the cross-layer approach §6 argues for.

**JA4SSH** captures SSH session cadence over a 200-packet rolling window as
`c<clen>s<slen>_c<cpkts>s<spkts>_c<cacks>s<sacks>`. FoxIO's published examples encode
behavior, not just identity, and one is a strong botnet tell: in a **reverse shell**
the ACK counts flip toward the server (`c76s76_c71s59_c0s70`) versus a forward
interactive session (`c36s36_c51s80_c69s0`). SSH brute-force and botnet-specific
JA4SSH values are, again, not public.

**The evasion ecosystem is mature and commodity.** uTLS, curl-impersonate and
CycleTLS make browser TLS mimicry a drop-in, and scraping/automation increasingly
ships with it by default. Chrome's 2023 extension-order randomization (§4) already
broke JA3-based blocking for the largest client population, which is what pushed the
ecosystem toward JA4's sorted, randomization-resilient design.

The through-line: JA4 (TLS) is deployed widely as a single signal, while the
multi-layer, coherence-based use that JA4+ actually enables, and that is hardest to
evade, is still mostly unpublished. That gap is the space ja4-loko is built to work
in.

### 7.1 Ground-truth JA4T values (targets and sensor validation)

From FoxIO's `ja4plus-mapping.csv` and the JA4TScan README, verbatim. These double as
spoofing targets for `spoof/tcp` and as expected outputs for the ingress sensor:

| Source                     | JA4T                                     |
|----------------------------|------------------------------------------|
| Windows 10/11              | `64240_2-1-3-1-1-4_1460_8`               |
| Ubuntu Linux               | `65535_2-4-8-1-3_1460_8`                 |
| macOS                      | `65535_2-1-3-1-1-8-4-0-0_1460_6`         |
| Cloudflare (JA4TS pair)    | `65535_2-4-8-1-3_1400_13` / `65535_2-1-1-4-1-3_1400_13` |
| Tencent scanner            | `29200_2-4-8-1-3_1424_7`                 |

Note how the **option-kind sequence** alone separates Windows (`2-1-3-1-1-4`) from
Linux (`2-4-8-1-3`) from macOS: the field a value-only egress rewriter (§5) cannot
yet forge, which is precisely why cross-layer coherence holds.

---

## 8. Ethics and scope

Everything here is for authorized security research, testing your own infrastructure,
and defensive measurement. Fingerprint spoofing has legitimate uses (privacy,
censorship circumvention, red-team emulation, and testing that your own detections
survive evasion) and illegitimate ones. ja4-loko is a measurement and research rig:
it fingerprints connections to a server you run and forges fingerprints of traffic
you originate, so you can study the detection/evasion boundary. Do not point the
spoofing tools at systems you are not authorized to test.

---

## References

- FoxIO, *JA4+ Network Fingerprinting*. https://github.com/FoxIO-LLC/ja4
- FoxIO, *JA4* and *JA4H* specs, `technical_details/JA4.md`, `technical_details/JA4H.md`.
  (Note: JA4T and JA4SSH have **no** spec file in `technical_details/`; their
  construction is defined by the reference implementations in `zeek/ja4t/`,
  `zeek/ja4ssh/` and `python/ja4ssh.py`, plus FoxIO blog posts.)
- FoxIO, `ja4plus-mapping.csv` (verbatim JA4T values used in §7.1).
- FoxIO blog, *JA4SSH* examples (2023-09-26; mirrored APNIC 2023-11-22).
- Cloudflare, JA4 / JA4 Signals in bot management (2024-08-12).
- GreyNoise, scraper-botnet JA4H+JA4T clustering (~2025-07-09; values withheld).
- Matoušek, Ryšavý, Burgetová, *Using JA4+ Fingerprints for Malware Detection in
  Encrypted Traffic*, CNSM 2024.
- Jarad & Bicakci, arXiv:2602.09606 (JA4 web-bad-bot detection, AUC 0.998).
- Fayolle et al., arXiv:2606.30119 (browser-agent detection; JA4 alone 0.454 on
  14-class tool attribution, near-perfect with the browser layer added).
- Venugopalan et al., *FP-Inconsistent*, IMC 2025 / arXiv:2406.07647 (evasive bots
  break fingerprint consistency; data-driven spatial and temporal rule mining).
- ntop, *Beyond JA3/JA4: nDPI traffic fingerprint* (2025-08-25): the
  `SHA256(OS-fingerprint, JA4)` cross-layer hash.
- RFC 8701, *Applying GREASE to TLS Extensibility*; RFC 1624, *Incremental Checksum*.
- refraction-networking/utls; lwthiker/curl-impersonate; Danny-Dasilva/CycleTLS.

Full sourced backing for §6.1 and §7 (deployment, verified C2 signatures, evasion
tooling, corrections) is in `research-notes.md`. Several open-web "JA4 database"
sites were found to be AI-fabricated and are deliberately excluded.
