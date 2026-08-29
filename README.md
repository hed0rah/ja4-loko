# ja4-loko

JA4+ network fingerprinting for research: a server that fingerprints who connects to
it, the beginnings of a toolkit that forges those fingerprints, and a whitepaper on
the spoofing/evasion boundary.

The server and the spoofer are built against each other, so every fingerprint the
toolkit forges can be checked at the wire by the thing receiving it:

1. **`cmd/ja4-loko`**: a web server that sits on a port, serves HTML, and computes
   the JA4+ fingerprints of every client from raw wire data (not framework
   callbacks), logging one JSON line per connection.
2. **`spoof/` + `cmd/loko-spoof`**: a spoofing toolkit that emits controlled
   fingerprints and verifies them against the server.
3. **`whitepaper/`**: a technical paper on JA4+ spoofing, evasion, and how JA4 is
   (and mostly isn't yet) used to track botnets in the wild.

## Status

| Fingerprint | Layer | ja4-loko | validated |
|-------------|-------|----------|-----------|
| JA4  | TLS ClientHello | computed from raw bytes (TCP and QUIC) | **yes**: byte-exact vs FoxIO pcap vectors |
| JA4 `q` | QUIC Initial | decrypt the Initial (RFC 9001), fingerprint the ClientHello; UDP `-quic` | **yes**: byte-exact vs FoxIO wireshark ground truth |
| JA4S | TLS ServerHello | our own ServerHello (self-fingerprint) | **yes**: byte-exact vs FoxIO pcap vector |
| JA4H | HTTP request    | raw request head, HTTP/1.1 and HTTP/2 (HPACK) | vs FoxIO structure; h2 pseudo-headers excluded |
| JA4X | X.509 cert      | our own cert's OID structure | **yes**: OID hashing pinned to published value |
| JA4T / JA4TS | TCP SYN / SYN-ACK | **live** via eBPF tc sensor (`-iface`, kernel 6.6+), IPv4+IPv6 | assembler validated vs FoxIO OS values |
| JA4L / JA4LS | latency + TTL | **live** via the same tc sensor (µs, TTL/hop-limit) | formula matches Zeek reference; endpoint caveat noted |
| JA4 spoof  | TLS       | **done**: uTLS, 6 browser profiles | **yes**: forged Chrome JA4 matches FoxIO's published value |
| JA4H spoof | HTTP      | 3 profiles, end-to-end verified MATCH | **yes** |
| JA4T spoof | TCP SYN   | eBPF tc/egress rewriter (full JA4T incl. option order) + raw-socket crafter | **yes**: Phase B forges Windows from Linux, tcpdump-correct checksum |

## Detection features

Beyond echoing fingerprints, the server (`/json`, `/stats`):

- **flags known-bad**: every client's JA4/JA4H is matched against a curated catalog
  of published malware/C2 fingerprints (Sliver, Cobalt Strike, IcedID, ...); hits show
  in `/json` and an `ALERT` log line. `-intel <ja4plus-mapping.csv>` loads a full feed.
- **aggregates**: `/stats` returns per-JA4 counts, unique peers, and first/last seen,
  the ja4-loko analog of Cloudflare's JA4 Signals.
- **self-fingerprints**: reports its own JA4S/JA4X. Instructive: a Go TLS server's JA4S
  is byte-identical to Sliver C2, because JA4S fingerprints the library, not the app.
- **sees half-open scans**: with `-iface`, a client that sends a SYN and never answers
  the SYN-ACK is still recorded, as `event=abandoned_handshake` with its JA4T and our
  retransmit ladder. Such a client never reaches TLS, so nothing above the transport
  layer logs it at all.

## Why "from the wire"

Computing JA4 from a TLS library's parsed `ClientHelloInfo` is lossy and wrong: the
library strips GREASE, hides raw extension order, and drops extensions it doesn't
model. ja4-loko peeks the raw ClientHello off the socket, parses it itself, then
replays the untouched bytes into the standard TLS stack. Same story for JA4H and
header order. See the whitepaper §2.

## Quickstart

Requires `GOTOOLCHAIN=local` on Go 1.22 (deps are pinned to 1.22-compatible
versions; see Dependencies).

```sh
# 1. the server (JA4 + JA4S + JA4H + JA4X, h1 and h2). -iface adds the eBPF
#    transport members; -quic fingerprints QUIC clients (JA4 q) on UDP.
go run ./cmd/ja4-loko -addr :8443
sudo go run ./cmd/ja4-loko -addr 127.0.0.1:8443 -iface lo -quic 127.0.0.1:8443
curl -sk --http2 https://localhost:8443/json | jq   # h2 -> JA4H version 20
#    then browse to https://localhost:8443 (accept the self-signed cert), or:
curl -sk https://localhost:8443/json

# 2a. forge a JA4H (HTTP) against it: confirmed MATCH by the server
go run ./cmd/loko-spoof -target 127.0.0.1:8443 -profile chrome

# 2b. forge a JA4 (TLS) via uTLS: watch the fingerprint change per browser
go run ./cmd/loko-spoof -target 127.0.0.1:8443 -tls all
```

`-tls all` prints the gradient, e.g.:

```
go-stock     t13d141000_cbb2034c60b8_e7c285222651   <- Go stdlib control
chrome       t13d1516h2_8daaf6152771_02713d6af862   <- matches FoxIO's published Chrome JA4
firefox      t13d1715h2_5b57614c22b0_5c2c66f702b0
safari       t13d2014h2_a09f3c656075_14788d8d241b
ios          t13d2613h2_2802a3db6c62_845d286b0d67
```

Run the tests (JA4 is checked against FoxIO's own reference ClientHellos):

```sh
GOTOOLCHAIN=local go test ./...
```

The eBPF sensor is compiled and embedded by `go generate ./internal/sensor` (bpf2go);
the committed `ja4lt_bpfel.o` means a plain `go build` works without clang. To rebuild
the standalone object for manual `bpftool` attach, use `bpf/Makefile`.

## Putting it in front of a real site

By default ja4-loko *is* the web server: it terminates TLS with a throwaway
self-signed cert and serves its own page. Two flags turn it into a front end for a
site you already run, so the fingerprints come from real visitors instead of curl.

| | `-passthrough host:port` | `-proxy http://host:port` |
| --- | --- | --- |
| TLS | never terminated, raw TCP is spliced | terminated by ja4-loko, re-opened to the backend |
| certs / keys | stay on the backend, ja4-loko holds none | ja4-loko needs a cert the clients trust |
| vhosts | backend routes on SNI as before | one backend URL, client `Host` forwarded |
| fingerprints | JA4, JA4T, JA4L | JA4, JA4S, JA4H, JA4X, JA4T, JA4L |
| handed downstream | PROXY protocol v2 (client IP + JA4 TLV) | `X-JA4` / `X-JA4H` on the forwarded request |
| protocols | anything, ALPN is the backend's business | HTTP/1.1 only, one request per connection |
| blast radius | ja4-loko cannot break or read TLS | full MITM of your own site |

**Use `-passthrough` in front of a production site.** It is the only one of the two
that cannot break TLS, keeps h2/h3 ALPN, keeps nginx's certs and vhost config, and
does not buffer bodies. The cost is JA4H: the payload stays encrypted, so the HTTP
fingerprint is not available.

```sh
# nginx moves to 127.0.0.1:8443 with `proxy_protocol` on its listen line;
# ja4-loko takes :443, fingerprints, splices, and hands nginx the real client IP.
sudo ja4-loko -addr :443 -passthrough 127.0.0.1:8443 -proxy-proto \
  -only example.com -collect ~/ja4-corpus
```

`-only <host>` scopes logging and `-collect` to a single SNI. Other vhosts are still
served in full: passthrough splices them, `-proxy` forwards them, direct mode answers
them. They just leave no record. Matching is on SNI, so a client that sends none never
matches, which incidentally drops bare-IP scanners. `-collect` banks one raw
ClientHello per unique JA4, which `loko-spoof` can replay later.

nginx side, to log the real IP and the JA4 that rode along in the PROXY header:

```nginx
set_real_ip_from 127.0.0.1;
set_real_ip_from ::1;
real_ip_header proxy_protocol;

# custom TLV 0xE4 carries the JA4 string. requires nginx >= 1.23.2;
# on older builds drop this line and correlate on IP + timestamp instead.
log_format ja4 '$remote_addr $proxy_protocol_tlv_0xe4 "$request" $status';
```

What bites on the first cutover: nginx now sees `$server_port` as 8443,
so redirects it generates leak `:8443` (fix with `port_in_redirect off;` or
`absolute_redirect off;`), and if ja4-loko exits, :443 is dead. Run it under systemd
with `Restart=always`, not `nohup`.

`-proxy` is the demo/lab mode: it terminates, so it gets JA4H and can inject
`X-JA4`/`X-JA4H` into the forwarded request (client-supplied copies of those headers
are stripped first, same trust boundary as `X-Forwarded-For`), and `-proxy-footer`
splices a visible fingerprint strip into `text/html`. It forces ALPN to http/1.1,
closes the connection after each request, and buffers bodies, so it is not something
to put in front of a site you care about.

```sh
ja4-loko -addr :8443 -proxy http://127.0.0.1:8080 -proxy-footer
```

## The spoofability gradient

The project is organized around one observation: fingerprints get harder to forge as
you go down the stack, because control moves from app to library to kernel.

- **JA4H (HTTP)**: trivial. `loko-spoof` produces three distinct browser JA4Hs
  with zero dependencies, all confirmed by the server.
- **JA4 (TLS)**: moderate. `loko-spoof -tls` forges six browser ClientHellos via
  uTLS; the forged Chrome JA4 matches FoxIO's published value exactly.
- **JA4T (TCP)**: hard but done. The kernel owns SYN options; the eBPF egress
  rewriter (`spoof/tcp`) forges them anyway. Phase A rewrites window/MSS/wscale;
  Phase B resizes the SYN to forge the option order too. So the kernel fingerprint is
  not unspoofable: it just costs an eBPF program.
- **Cross-layer coherence**: each layer above is forgeable on its own, so the real
  bar is forging all of them at once and keeping them consistent, live. JA4L is where
  that stops being a matter of writing the right bytes: it measures propagation delay,
  and no field carries it. That cost curve is the whitepaper's thesis, and the reason
  the sensor records JA4, JA4H, JA4T and JA4L against one connection.

## Layout

```
cmd/ja4-loko     the fingerprinting server
cmd/loko-spoof   spoof JA4H (HTTP) and JA4 (TLS, uTLS)
cmd/loko-synt    raw-socket JA4T SYN crafter
cmd/loko-tcspoof eBPF tc/egress JA4T rewriter
cmd/loko-decode  decode any JA4+ fingerprint into labeled parts
internal/ja4     JA4 / JA4H / JA4T computation + TCP option primitives (stdlib; QUIC uses x/crypto/hkdf)
internal/server  raw-ClientHello peek, TLS, ordered HTTP parse, logging, HTML
internal/sensor  cilium/ebpf loader for the tc/TCX sensor (bpf2go); implements TCPSource
internal/tcspoof cilium/ebpf loader for the tc/egress rewriter
bpf/             tc/clsact sensor (ja4lt): JA4T/JA4TS/JA4L/JA4LS + abandoned handshakes; ja4t.bpf.c is a standalone XDP reference
spoof/           JA4H + uTLS JA4 spoofers, OS profiles; eBPF tc/egress rewriter (tcp/)
scripts/         coherence.sh cross-layer residue harness
whitepaper/      the paper + sourced research notes
docs/            deep-dive field manual + per-member anatomy pages (docs/anatomy/)
CHEATSHEET.md    command reference and JA4+ field decoder
```

The `docs/anatomy/` pages render each JA4+ member character-by-character with
hover margin cards (hed0rah audio-anatomy house style); regenerate with
`python3 docs/anatomy/gen.py`. They are droppable into hed0rah.github.io.

## Dependencies

The fingerprint-computation core (`internal/ja4`) is **pure standard library**, apart
from the QUIC Initial decryption, which needs `golang.org/x/crypto/hkdf`. The spoofer,
the live sensor and the HTTP/2 request path bring the rest, pinned to versions that
build on Go 1.22 under `GOTOOLCHAIN=local` (newer releases require Go 1.24 or 1.25):

- **github.com/refraction-networking/utls v1.6.7**: forges JA4 (TLS ClientHello).
- **github.com/cilium/ebpf v0.15.0**: loads the eBPF sensor from Go, reads its map,
  and provides `bpf2go` codegen (`internal/sensor/ja4lt_bpfel.{go,o}`).
- **golang.org/x/net** (h2 framer + HPACK) and **golang.org/x/crypto** (QUIC HKDF).

## License

ja4-loko implements FoxIO's JA4+ suite. Following FoxIO's own structure:

- **JA4** (TLS client fingerprint) is BSD 3-Clause (see `LICENSE-JA4`).
- **The rest of JA4+** (JA4S, JA4H, JA4L, JA4X, JA4T, JA4SSH, ...) is the **FoxIO
  License 1.1** (see `LICENSE`). Permissive for research, academic, and internal
  use; **not for monetization**.

See `NOTICE.md` for attribution and scope. This is a research and testing tool.

## Scope

For authorized security research, testing your own infrastructure, and defensive
measurement only. See the whitepaper §8.
