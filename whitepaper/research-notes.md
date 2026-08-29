# Research notes: JA4+ in the wild (sourced backing for the whitepaper)

Verified findings with sources. Fingerprint values are quoted only where seen in a
fetched primary source. Unverified claims and premise corrections are flagged. This
file is the evidence base for `ja4-loko.md` §6-§7; the paper stays narrative, this
stays granular.

## Deployment

- **Cloudflare JA4 Signals**: "Advancing Threat Intelligence: JA4 fingerprints and
  inter-request signals," 2024-08-12 (https://blog.cloudflare.com/ja4-signals/).
  Computes hourly behavioral aggregates keyed on JA4 across ~15M unique JA4s;
  signals like `browser_ratio_1h`, `h2h3_ratio_1h`, `uas_rank_1h`. WAF field
  `cf.bot_management.ja4` (Enterprise + Bot Management). Cloudflare states plainly:
  *"Fingerprints can be easily spoofed"*, hence treating JA4 as a stable join key
  for population statistics, not an identity.
- **AWS CloudFront** JA4 (2024-10); **AWS WAF** JA4 + JA3/JA4 rate-based rules
  (2025-03). **Fastly** `tls.client.ja4` VCL var. **Akamai** JA4 fingerprint API.
  **F5 BIG-IP**, **HAProxy** (community Lua), **Google Cloud Armor**, ngrok, bunny,
  Azure Front Door, Vercel, Alibaba/Huawei; all in the FoxIO README tool table.
- **Analysis stacks:** Wireshark (C plugin, tshark >=4.0.6); Zeek (official FoxIO
  package v0.18.8, emits `ja4ssh.log` etc.); Suricata (`ja4.hash` sticky buffer,
  backported to 7.0.6; no raw `ja4.string`); Arkime; ntop nDPI/ntopng; Security
  Onion 3.0.0 (JA4+ gated on FoxIO license acceptance); Censys exposes `tls.ja4s`,
  `cert.parsed.ja4x`, `host.services.ja4tscan.fingerprint`; VirusTotal/GTI via
  `behaviour_network` with section wildcards, e.g. `t13d190900_*_97f8aa674fd9`.
- **Verified negatives:** Shodan has `ssl.ja3s`/`ssl.jarm` but NO `ssl.ja4`. Elastic
  ECS ships only JA3, no JA4 field. Splunk published content is JA3/JA3S only.

## The public IOC ecosystem is effectively dead

- abuse.ch SSLBL JA3 list frozen at 2021-08-03 (97 JA3-client entries, no JA3S/JA4).
  ThreatFox has no JA3/JA4 IOC type. `salesforce/ja3` archived read-only 2025-05-01.
- **JA4DB** (ja4db.foxio.io) is now auth-gated: the old open `GET /api/read/`
  endpoint returns 403/404. The only free anonymous JA4-malware mapping is the
  ~66-row `ja4plus-mapping.csv` in the FoxIO repo. Net: no public, actively
  maintained, malware-attributed JA4 IOC feed exists; that data consolidated behind
  commercial vendors (Hunt.io, Driftnet, Censys).

## Verified C2 / malware fingerprints (from ja4plus-mapping.csv + APNIC blog)

| Family / tool | Type | Value |
|---|---|---|
| Sliver agent (Go) | JA4 / JA4S | `t13d190900_9dc949149365_97f8aa674fd9` / `t130200_1301_a56c5b993250` |
| Sliver/Havoc C2 server | JA4X | `000000000000_4f24da86fad6_bf0f0589fc03` |
| Cobalt Strike beacon | JA4H | `ge11cn060000_4e59edc1297a_4da5efaf0cbd` |
| Cobalt Strike v4.9.1 (Win10) | JA4 / JA4S | `t12d190800_d83cc789557e_16bbda4055b2` / `t120300_c030_52d195ce1d92` |
| IcedID | JA4 / JA4S | `t13d201100_2b729b4bf6f3_9e7b989ebec8` / `t120300_c030_5e2616a54c73` |
| Qakbot C2 | JA4X | `2bab15409345_af684594efb4_000000000000` |
| SoftEther VPN (Flax Typhoon, Storm-0558) | JA4 | `t13d880900_fcb5b95cb75a_b0d3b4ac2a14` |
| Evilginx | JA4 | `t13d191000_9dc949149365_e7c285222651` |

**Critical caveat:** the Sliver middle hash `9dc949149365` is shared with Evilginx
and generic Go TLS: it is a **Go-stack fingerprint, not Sliver-specific**.
Separation requires JA4S/JA4X. This is the coherence argument in miniature: one layer
is ambiguous, the combination is not. (Our own `-tls all` demo shows the same Go
stack producing `..._cbb2034c60b8_...`: a single hash cannot tell Sliver from any
other Go program.)

## JA3 historical precedent + collisions (why single-hash fails)

- Salesforce blog values: Trickbot JA3 `6734f37431670b3ab4292b8f60f29984`; Emotet
  `4d7a28d6f2263ed61de88ca66eb011e3`; Cobalt Strike/Meterpreter beacon
  `72a589da586844d7f0818ce684948eea`, **shared** between Cobalt Strike and
  Meterpreter (both use the Windows socket), separable only by JA3S.
- Documented JA3 attribution collisions: `51c64c77e60f3980eea90869b68c58a8` =
  Emotet (Netresec) vs Dridex (SSLBL); `4d7a28...` = Emotet vs Tofsee: both are
  generic Windows schannel fingerprints.

## JA4SSH (SSH session behavior, 200-packet window)

Format `c<clen>s<slen>_c<cpkts>s<spkts>_c<cacks>s<sacks>`. Published examples encode
behavior: interactive `c36s36_c51s80_c69s0` vs **reverse shell**
`c76s76_c71s59_c0s70` (ACK counts flip to the server, the reverse-shell tell) vs
WinSCP exfil `c112s1460_c0s179_c21s0`. Named JA4SSH botnet/brute-force campaign
writeups: NOT FOUND.

## Evasion tooling taxonomy (predicts JA4 fidelity)

- **Reproduction (link the real TLS lib, highest fidelity):** curl-impersonate
  (NSS/BoringSSL), active fork lexiforest/curl-impersonate (Chrome 99-146, ECH);
  curl_cffi (exposes `tls_grease`, `tls_permute_extensions`).
- **Reconstruction (hand-model the hello):** uTLS (refraction-networking, the
  foundational lib; JA3/JA4 appear nowhere in it: it parrots ClientHellos, the
  hash is incidental); tls-client; **CycleTLS** (most JA4-aware; states outright
  *"JA4 (hash) is a report-only value; configuring with a JA4 hash will not change
  your fingerprint"*).
- **Real browser (no TLS spoofing needed):** undetected-chromedriver, Camoufox,
  puppeteer-stealth. Camoufox explicitly puts TLS/JA3 spoofing out of scope
  ("negotiated in NSS, below the spoofing layer"); a controlled test showed stock
  Firefox and Camoufox with **identical** JA3/JA4 yet different block outcomes:
  detection was at the JS layer, not TLS.
- **No vendor exposes JA4 as a user-controllable parameter.** Kameleo publishes the
  opposite: *"JA4 fingerprints are currently fixed per profile... a profile whose
  JA4 hash changes frequently would stand out as anomalous."*

## Chrome extension-order randomization (the JA3-killer)

- "TLS ClientHello extension permutation" (Chromium feature, chromestatus 5124606246518784); DevTrial Chrome
  106, **default Chrome 110** (~2023-02); per-connection. ~15! orderings -> a near
  unique JA3 per connection (Fastly, Stamus). This is why `salesforce/ja3` was
  archived and why JA4 sorts `_b`/`_c`.
- **GREASE (RFC 8701) is stripped by BOTH JA3 and JA4**, so GREASE is *not* a
  JA3-vs-JA4 differentiator (sorting is). GREASE matters instead as a spoof tell:
  a "Chrome" hello lacking GREASE is inconsistent, but because JA4 strips it, that
  inconsistency is invisible to JA4 and must be checked separately.
- Post-quantum drift: Chrome shipped X25519**MLKEM768** by default in **Chrome 131**
  (Nov 2024); Go 1.24 (Feb 2025) made it the Go default: both shifted large
  populations of JA4 `_c` values at once. (Commonly misattributed to Chrome 124.)

## Academic work (the key reconciliation)

- **Matoušek, Ryšavý, Burgetová, "Using JA4+ Fingerprints for Malware Detection in
  Encrypted Traffic," CNSM 2024**: strongest peer-reviewed JA4-for-malware cite.
- **Jarad & Bicakci, arXiv:2602.09606 (2026-02)**: CatBoost on JA4 features,
  **AUC 0.998** separating web bad-bots (HTTP-library bots). Read in full; see
  "Primary reads" below before citing that number.
- **Fayolle et al., arXiv:2606.30119 (2026-06)**: on live browser-driving agents,
  **JA4 alone scores 0.454 accuracy** (worse than IP) because agents share JA4 with
  real browsers; the full multi-layer stack reaches near-perfect, and "stealth
  mechanisms often increase detectability." Read in full; see "Primary reads".
- **Reconciliation (the single most important point for the paper):** JA4 near-
  perfectly separates library-based bots and barely separates browser-driving bots.
  A single fingerprint's power collapses exactly when the adversary borrows a real
  browser's stack, which is precisely where cross-layer coherence takes over.
- **uTLS's own CVEs as coherence evidence:** CVE-2026-27017 (GREASE-ECH ciphersuite
  chosen randomly while real Chrome ties it to hardware AES pref, "impossible in
  Chrome," detectable ~50%/connection) and CVE-2026-26995 (missing padding extension
  for non-PQ Chrome 120). Both are intra-ClientHello consistency violations invisible
  to JA4 itself, proving the detection surface is strictly larger than any single
  fingerprint.
- **nDPI cross-layer hash:** ntop implements `SHA256(<OS fingerprint>, <JA4>)` and
  states single-fingerprint JA4 "leads to too many false positives"
  (https://www.ntop.org/beyond-ja3-ja4-introducing-ndpi-traffic-fingerprint/,
  2025-08-25). Direct prior art for this project's coherence thesis.

## Primary reads (full text, 2026-08-13)

Three papers read end to end because they define the state of the art for the
non-human-traffic paper. Numbers below are from the PDFs, not from abstracts.

### Jarad & Bicakci, arXiv:2602.09606v1 (2026-02-10), "When Handshakes Tell the Truth"

XGBoost and CatBoost over JA4 features. CatBoost: AUC 0.998, F1 0.9734, accuracy
0.9863 (XGBoost within 0.0002 on every metric). Feature importance ranks `ja4_b`
first, then `cipher_count` and `ext_count`. Their own Table 1 is honest about the
boundary: full-stack browser emulation is rated "Low / None" and sophisticated TLS
spoofing "Medium".

**Do not cite the 0.998 as an in-the-wild bot-detection rate.** Their own §4 says
why:

1. **It is not traffic.** The dataset is JA4DB (ja4db.com), a community fingerprint
   *catalog*: 227,404 rows, one row per catalogued fingerprint entry with metadata,
   not one row per connection.
2. **The label is a substring of a feature.** Rows were labeled "bad bot" when the
   `application` field contained "bot" (Googlebot/Bingbot/LinkedInBot were pulled out
   as good bots and dropped), and `application`, `os`, `device`, the verified flag and
   the observation count were then fed in *as features*. `ja4_b` and `ja4_c` are
   label-encoded to integers, so the model can memorise hash to label directly.
3. **Random 80/20 row split**, not grouped by application or fingerprint, so the same
   application appears in train and test.

What that measures is the accuracy of a lookup table over an already-labeled catalog,
which `internal/intel` does with no ML at all. The paper is still worth citing for the
weaker and true claim: where a labeled catalog exists, JA4 separates library-based
clients cleanly, and `ja4_b` (the sorted cipher list) carries most of that signal.

Two errors in it not to reproduce: it describes `JA4H_ab` as combining TLS ClientHello
characteristics with HTTP features (JA4H is purely HTTP, no TLS input), and its
reference [5] for the "30-35% dissimilarity between browsers" claim carries a URL
pointing at RFC 2660. The one heuristic worth keeping from §3.2 is the absence of
`Accept-Language` as a scripted-client tell.

### Fayolle et al., arXiv:2606.30119v1 (2026-06-29), "On the Internet, Nobody Knows You're an LLM Bot"

Honeysites plus six LLM web agents, the classic automation frameworks, HTTP scrapers,
and a human baseline (Chrome 144, Firefox 136 and 147), collected over four months.
1,370 fingerprints reach the classifier (HTTP scrapers excluded, no JS environment).

Per-layer results, **multi-class tool attribution and not binary human-vs-bot**, which
is the detail that gets misquoted:

| layer | accuracy | F1 |
|---|---|---|
| IP (address + ASN) | 0.596 | 0.540 |
| TLS (JA4 only) | 0.454 | 0.415 |
| browser fingerprinting (JS) | 0.931 | 0.931 |
| IP + TLS | 0.806 | 0.791 |
| IP + TLS + browser | near perfect | |

JA4 does not fail at detection here; it fails at telling 14 tools apart, because the
local agents drive a real Chrome and inherit its ClientHello. Cloud agents are the
opposite: ChatGPT Agent is classified perfectly on JA4 alone. Only 21 unique JA4
values across every tool tested. Stealth and undetected modes left JA4 unchanged and
raised detectability elsewhere by adding inconsistencies. OpenClaw and Claude Chrome
bypassed every defense tested, including CAPTCHAs and proof-of-work.

Three operational findings that constrain how ja4-loko aggregates:

- **One tool, several JA4s.** QUIC and TCP give different fingerprints, and offering
  `pre_shared_key` on a resumed session changes the extension list, so a fresh and a
  resumed handshake from the same client differ in `ja4_c`. Per-client aggregation has
  to key on (JA4, resumed?) or it will invent fingerprint churn that is not there.
- **A CDN in front means you fingerprint the CDN.** Their curl and wget visits to a
  Cloudflare-protected site logged *Cloudflare's* JA4, because those clients cannot
  hold the `cf_clearance` cookie and got proxied.
- **JA4 drifts with the TLS library, not the browser.** Firefox 136 to 147 differs
  only by `compress_certificate`, from an NSS bump.

Their scoring scheme is reusable: Intra-Score (share of a tool's connections carrying
its dominant fingerprint), V-Score (intra x inter), A-Score (summed V-Score per tool).
That is a cleaner way to state "how discriminative is this fingerprint for this
client" than a raw count.

### Venugopalan et al., arXiv:2406.07647v3, IMC 2025, "FP-Inconsistent"

The closest prior art to this project's coherence thesis, proved one layer up. Honey
site running DataDome and BotD, traffic bought from 20 bot services on SEOClerks that
advertise "realistic and undetectable" traffic, 507,080 requests. Baseline evasion:
52.93% against DataDome, 44.56% against BotD.

The finding: evasive bots do alter fingerprint attributes, and cannot keep the altered
attributes consistent with each other. They split this into **spatial** inconsistency
(two attributes within one request) and **temporal** inconsistency (one immutable
attribute across requests from the same device).

The method is the part worth stealing. Real devices have a bounded number of valid
configurations, so for a pair of attributes you rank each value of A by how many
distinct values of B it appears with, and the top of that ranking is where the lying
is. Concretely: requests claiming to be iPhones carried 83 distinct screen
resolutions, and 9 of the 10 resolutions with the highest evasion rate do not exist on
any real iPhone. Same pattern for IP geolocation against the JS timezone, and for
`navigator.platform` changing across requests carrying the same first-party cookie.

Results: rules cut evasion by 48.11% (DataDome) and 44.95% (BotD) at a 96.84% true
negative rate on real student traffic, and lost only 0.23-0.42% accuracy on a held-out
20%, so the rules generalise. Brave and Tor did not trip the spatial rules because
their alterations are internally consistent, which is exactly the point.

### What none of the three did

FP-Inconsistent and Fayolle's strongest layer both need JavaScript in the client, and
Jarad needs a pre-labeled catalog. Nobody has run the excessive-configuration rule
generator over the **passive network layers** (JA4 x JA4T x JA4L x JA4H), which need
no client-side code, survive a headless browser, and are what ja4-loko already
collects per connection in passthrough mode. Nobody in the three measures timing at
all, and we have JA4L. That is the gap the next paper should take.

## Flagged gaps / corrections

1. **No published JA4/JA4T/JA4SSH for Mirai or any IoT botnet.** The classic Mirai
   sig (TCP seq == dest IP) is a hand rule, NOT a JA4T; the two get conflated. Open,
   measurable research target for ja4-loko.
2. Mythic JA4/JA4S/JA4X: not found (only a shared Python-aiohttp JARM).
3. Worked DDoS-botnet JA4H/JA4T clustering with values: not found. The one genuine
   multi-layer case is GreyNoise's scraper botnet (~2025-07-09, JA4H+JA4T; values
   withheld).
4. "JA4L detects VPNs/proxies" is a third-party inference. FoxIO's actual VPN work is
   **JA4T/JA4TS-based** (Surfshark/NordVPN post, 2024-05). Do not attribute VPN
   detection to JA4L.
5. arXiv:2607.08465 (JA4-JEPA) v2 is a **withdrawal**: do not cite its metrics.
6. `technical_details/` has full text only for JA4 (+ a JA4H stub); JA4S/L/T/X/SSH/D
   exist only as PNG diagrams. Only JA4 is both BSD-licensed and fully text-specified.
7. AVOID: threatrelay.com JA4 pages are AI-fabricated; several open-web "JA4
   databases" are unreliable.
