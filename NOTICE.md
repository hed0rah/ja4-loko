# NOTICE

ja4-loko implements the **JA4+ suite of network fingerprints**, created by FoxIO.

- **JA4** (the TLS client fingerprint) is open source under the **BSD 3-Clause**
  license, the same as JA3. FoxIO does not assert patent claims over JA4.
- **JA4S, JA4H, JA4L, JA4LS, JA4X, JA4T, JA4TS, JA4SSH, JA4TScan** and the rest of the
  suite (collectively **JA4+**) are licensed under the **FoxIO License 1.1**. That
  license is permissive for research, academic, and internal business use, but is
  **not permissive for monetization**. All JA4+ methods are patent pending. "JA4+" is
  a trademark of FoxIO.

ja4-loko is a research and testing tool. It is not a commercial product and must not
be used to monetize the FoxIO License 1.1 methods. Using it does not grant any rights
beyond those in the applicable licenses.

Reference and license text:

- JA4+ suite: https://github.com/FoxIO-LLC/ja4
- FoxIO License 1.1: https://github.com/FoxIO-LLC/ja4/blob/main/LICENSE-JA4%2B
- License FAQ: https://github.com/FoxIO-LLC/ja4/blob/main/License%20FAQ.md

The QUIC Initial decryption follows RFC 9001; the fingerprint construction was
cross-checked against FoxIO's published reference implementations (Zeek, Python,
Wireshark) and pcap vectors.
