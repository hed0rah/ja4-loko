package server

import (
	"bytes"
	"html/template"
)

var page = template.Must(template.New("index").Parse(`<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>ja4-loko</title>
<style>
  :root { color-scheme: dark; }
  body { background:#0d0f12; color:#d7dde3; font:15px/1.5 ui-monospace,SFMono-Regular,Menlo,monospace; margin:0; padding:2rem; }
  main { max-width:820px; margin:0 auto; }
  h1 { font-size:1.4rem; letter-spacing:.02em; margin:0 0 .2rem; color:#e98c2a; }
  .sub { color:#6b7480; margin:0 0 1.6rem; }
  .fp { background:#14181d; border:1px solid #232a31; border-radius:8px; padding:1rem 1.1rem; margin:0 0 1rem; }
  .fp h2 { font-size:.8rem; text-transform:uppercase; letter-spacing:.08em; color:#6b7480; margin:0 0 .5rem; }
  .val { font-size:1.05rem; color:#8fd18a; word-break:break-all; }
  .raw { color:#8a929b; font-size:.85rem; word-break:break-all; margin-top:.4rem; }
  .kv { display:grid; grid-template-columns:8rem 1fr; gap:.2rem .8rem; margin-top:.4rem; font-size:.85rem; }
  .kv span:first-child { color:#6b7480; }
  .na { color:#c2603a; }
  a { color:#e98c2a; }
  footer { color:#4d555f; font-size:.8rem; margin-top:2rem; }
</style>
</head>
<body>
<main>
  <h1>ja4-loko</h1>
  <p class="sub">your connection, fingerprinted at the wire. reload to see cookie-dependent JA4H change. <a href="/json">/json</a> <a href="/stats">/stats</a></p>

  {{if .Labels}}<div class="fp" style="border-color:#c2603a;background:#241611">
    <h2 style="color:#c2603a">known-fingerprint match</h2>
    {{range .Labels}}<div class="val na">{{.Fingerprint}} = {{.Name}} ({{.Kind}}){{if .Note}} &mdash; {{.Note}}{{end}}</div>{{end}}
  </div>{{end}}

  <div class="fp">
    <h2>JA4 &mdash; TLS client</h2>
    <div class="val">{{.JA4}}</div>
    <div class="raw">{{.JA4R}}</div>
  </div>

  <div class="fp">
    <h2>JA4H &mdash; HTTP client</h2>
    <div class="val">{{.JA4H}}</div>
  </div>

  {{if .JA4S}}<div class="fp">
    <h2>JA4S / JA4X &mdash; this server (Go stack)</h2>
    <div class="val">{{.JA4S}}</div>
    <div class="raw">{{.JA4X}} &mdash; note: a Go TLS server is indistinguishable from Sliver C2 at these layers</div>
  </div>{{end}}

  <div class="fp">
    <h2>JA4T / JA4L &mdash; TCP transport (eBPF sensor)</h2>
    {{if .JA4T}}<div class="kv">
      <span>ja4t</span><span>{{.JA4T}} &mdash; your SYN</span>
      <span>ja4ts</span><span>{{.JA4TS}} &mdash; server SYN-ACK</span>
      <span>ja4l</span><span>{{.JA4L}} &mdash; latency_us _ ttl (64 linux/mac, 128 windows)</span>
      <span>ja4ls</span><span>{{.JA4LS}}</span>
    </div>
    {{else}}<div class="val na">unavailable &mdash; start the eBPF sensor (sudo -iface &lt;iface&gt;) to capture transport fingerprints</div>{{end}}
  </div>

  <div class="fp">
    <h2>observed</h2>
    <div class="kv">
      <span>peer</span><span>{{.Peer}}</span>
      <span>alpn</span><span>{{if .ALPN}}{{range .ALPN}}{{.}} {{end}}{{else}}(none){{end}}</span>
      <span>user-agent</span><span>{{if .UserAgent}}{{.UserAgent}}{{else}}(none){{end}}</span>
    </div>
  </div>

  <footer>ja4-loko &mdash; JA4+ fingerprinting for research. fingerprints computed from raw wire data, not crypto/tls callbacks.</footer>
</main>
</body>
</html>`))

func renderHTML(res Result) []byte {
	var buf bytes.Buffer
	_ = page.Execute(&buf, res)
	return buf.Bytes()
}
