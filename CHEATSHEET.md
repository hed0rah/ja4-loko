# ja4-loko cheatsheet

quick reference for driving the tools. all go commands assume `GOTOOLCHAIN=local`
(deps are pinned to go 1.22). anything touching the sensor or the egress rewriter
needs root.

## build and test

    export GOTOOLCHAIN=local
    go build ./...
    go test ./...                      # JA4 validated vs FoxIO vectors
    go generate ./internal/sensor      # rebuild the embedded eBPF (needs clang)

## the server

    go run ./cmd/ja4-loko -addr :8443                 # JA4/JA4S/JA4H/JA4X, h1 + h2
    sudo go run ./cmd/ja4-loko -addr 127.0.0.1:8443 -iface lo    # + JA4T/JA4TS/JA4L/JA4LS
    sudo go run ./cmd/ja4-loko -addr '[::1]:8443' -iface lo      # IPv6 (JA4L uses hop-limit)
    go run ./cmd/ja4-loko -addr :8443 -quic :8443    # + fingerprint QUIC clients (JA4 q) on UDP
    curl -sk --http2 https://localhost:8443/json | jq -r .ja4h   # h2 -> version 20

flags: `-addr` listen address, `-iface` interface for the eBPF transport sensor
(omit to disable), `-quic` UDP address for QUIC clients, `-intel` a FoxIO
ja4plus-mapping.csv, `-collect` a directory to bank raw ClientHellos. the front-end
flags (`-passthrough`, `-proxy`, `-proxy-proto`, `-proxy-footer`, `-only`) are below.
in its default mode it serves its own page under a self-signed cert, so clients need
`-k` or a click-through.

## front a real site

    # passthrough: peek the ClientHello, splice raw TCP, never terminate TLS.
    # nginx keeps its certs and vhosts; this is the production-safe mode.
    sudo go run ./cmd/ja4-loko -addr :443 -passthrough 127.0.0.1:8443 -proxy-proto \
      -only example.com -collect ~/ja4-corpus

    # reverse proxy: terminates TLS, so it gets JA4H and can inject headers.
    # h1 only, buffers bodies, closes per request. lab tool.
    go run ./cmd/ja4-loko -addr :8443 -proxy http://127.0.0.1:8080 -proxy-footer

`-passthrough` yields JA4 + JA4T + JA4L but not JA4H: the payload stays encrypted.
`-proxy-proto` prepends PROXY protocol v2 carrying the real client IP and the JA4 in
TLV `0xE4` (nginx reads it as `$proxy_protocol_tlv_0xe4`, needs nginx >= 1.23.2).
`-only <host>` scopes logging and `-collect` to one SNI in every mode; other vhosts
are still served, they just leave no record. see the README for the nginx side.

## read your own fingerprint

    curl -sk https://127.0.0.1:8443/json | jq          # ja4/ja4s/ja4h/ja4x/ja4t/ja4ts/ja4l/ja4ls/labels
    curl -sk https://127.0.0.1:8443/stats | jq         # per-JA4 counts / unique peers
    curl -sk https://127.0.0.1:8443/ | less            # HTML view
    # browser: https://localhost:8443 (accept the cert)

## detection: flag known-bad clients

    go run ./cmd/ja4-loko -intel ja4plus-mapping.csv   # load a full FoxIO feed
    # a client whose JA4/JA4H matches a known C2 shows in /json "labels" + an ALERT log.
    # built-in catalog already covers Sliver, Cobalt Strike, IcedID, Qakbot, ...

## half-open scans

with `-iface` set, the sensor also reports handshakes that were answered but never
completed. they never reach TLS, so nothing else logs them at all:

    {"event":"abandoned_handshake","peer":"192.0.2.7:45343",
     "ja4t":"64240_2-4-8-1-3_1460_7",
     "ja4ts":"65160_2-4-8-1-3_1460_10_1-2-4-8","ttl":64}

the trailing `1-2-4-8` is our SYN-ACK retransmit ladder in seconds, `-R<n>` if the
stack gave up and sent a RST. swept every 30s, each flow reported once.

## decode any JA4+ fingerprint

    go run ./cmd/loko-decode t13d1516h2_8daaf6152771_02713d6af862
    curl -sk https://127.0.0.1:8443/json | jq -r .ja4 | go run ./cmd/loko-decode
    go run ./cmd/loko-decode < fingerprints.txt        # one per line
    # auto-detects JA4/JA4S/JA4H/JA4T/JA4L/JA4X/JA4SSH and labels every segment

the `ja4_r` field in /json is the raw, un-hashed JA4 (shows exactly what is hashed).

## spoof JA4H (HTTP) - no root

    go run ./cmd/loko-spoof -target 127.0.0.1:8443 -profile chrome
    go run ./cmd/loko-spoof -profile list              # chrome, curl, firefox
    # prints intended vs observed JA4H, confirms MATCH

## spoof JA4 (TLS, uTLS) - no root

    go run ./cmd/loko-spoof -target 127.0.0.1:8443 -tls chrome
    go run ./cmd/loko-spoof -target 127.0.0.1:8443 -tls all    # gradient table
    go run ./cmd/loko-spoof -tls list                 # chrome, firefox, safari, ios, edge, chrome-pq

`-tls all` dials as stock Go and as each browser so you can watch the JA4 change.
with the sensor + rewriter running, `-tls <p>` also prints the observed JA4T.

## craft an arbitrary JA4T (raw socket) - root

    sudo go run ./cmd/loko-synt -target 127.0.0.1:8443 -profile windows
    sudo go run ./cmd/loko-synt -target '[fd00::2]:8443' -profile windows   # IPv6
    # profiles: windows, ubuntu, macos. emits one SYN with that OS's options.
    # the sensor captures it even though no real connection opens. v4 and v6.

## forge JA4T on egress (eBPF tc) - root

    sudo go run ./cmd/loko-tcspoof -iface lo -profile windows           # Phase A: values
    sudo go run ./cmd/loko-tcspoof -iface lo -profile windows -order    # Phase B: + option order
    # stays running; forges outbound SYNs. Phase A rewrites window/mss/wscale;
    # -order (Phase B) resizes the SYN and forges the full JA4T, option order included.

## measure cross-layer residue

    sudo scripts/coherence.sh chrome windows
    # forges JA4=chrome and JA4T=windows at once, prints which JA4T fields
    # leaked the real host stack.

## eBPF by hand (bpftool)

    cd bpf && make                                     # -> ja4t.bpf.o
    sudo bpftool prog loadall ja4t.bpf.o /sys/fs/bpf/ja4t type xdp
    sudo bpftool net attach xdpgeneric pinned /sys/fs/bpf/ja4t/xdp_ja4t dev <iface>
    sudo bpftool map dump name ja4t_map                # captured SYN fingerprints
    sudo bpftool net detach xdpgeneric dev <iface>
    sudo rm -rf /sys/fs/bpf/ja4t

## veth test rig (real ethernet, not loopback)

    sudo ip link add veth0 type veth peer name veth1
    sudo ip addr add 192.0.2.1/24 dev veth0
    sudo ip addr add 192.0.2.2/24 dev veth1
    sudo ip link set veth0 up && sudo ip link set veth1 up
    # server+sensor on veth0's ip, client (loko-synt/spoof) targets it
    sudo ip link del veth0                             # teardown

## JA4+ field decoder

JA4  `t13d1516h2_8daaf6152771_02713d6af862`
      t   = TCP (q = QUIC)
      13  = TLS 1.3
      d   = SNI present (i = none, an IP)
      15  = 15 cipher suites
      16  = 16 extensions (counts SNI+ALPN)
      h2  = first ALPN = h2
      _   sha256[:12] of sorted ciphers
      _   sha256[:12] of sorted extensions + sigalgs

JA4H `ge11cn05enus_hash_hash_hash`
      ge = GET   11 = HTTP/1.1   c/n = cookie present/none   r/n = referer
      05 = header count   enus = first Accept-Language
      _  hashes of: header order, cookie names, cookie name=values

JA4T `64240_2-4-8-1-3_1460_8`   (JA4TS = same, from the server SYN-ACK)
      64240      = TCP window
      2-4-8-1-3  = option kinds in order (2 MSS, 4 SACK-perm, 8 timestamps,
                   1 NOP, 3 window-scale; 0 = EOL/padding)
      1460       = MSS value
      8          = window scale
      _1-2-4-8   = JA4TS only, and only when the handshake failed: seconds
                   between SYN-ACK retransmits, then -R<n> on a RST

JA4L `1203_64`   (JA4LS = same, server-leg; at an endpoint that is ~our proc time)
      1203       = one-way latency estimate, microseconds ((ack-synack)/2)
      64         = TTL / IPv6 hop-limit (64 linux/mac, 128 windows, 255 gear, minus hops)

ground-truth JA4T: windows `64240_2-1-3-1-1-4_1460_8`,
ubuntu `65535_2-4-8-1-3_1460_8`, macos `65535_2-1-3-1-1-8-4-0-0_1460_6`.

## gotchas

- `GOTOOLCHAIN=local` always; newer utls/cilium-ebpf want go 1.24/1.25.
- sensor/rewriter need root; the sensor attaches via tc/TCX, which needs Linux kernel 6.6+ (works on lo/veth).
- loopback skips checksum validation, so use veth to prove packets are well-formed.
- the server advertises h2 and http/1.1, and reads both request paths by hand to keep
  header order intact. `-proxy` is the exception: it forces http/1.1 so every client
  lands on the path the proxy handles.
- `-only` matches on SNI, so a client that sends none never matches.
