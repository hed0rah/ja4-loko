#!/usr/bin/env python3
"""Generate JA4+ fingerprint anatomy pages in the hed0rah audio-anatomy house style.

Each page treats a fingerprint STRING like a byte header: every character is a cell,
every fingerprint segment is a field. Hover a field or a character to light it and
read the decode in the margin card; click to pin. The <head>/style is reused verbatim
from the wav anatomy page so the look and theme toggle match exactly.

  python3 gen.py            # writes ja4.html, ja4s.html, ... and index.html here

Field kinds -> colors:  value=enum(blue)  flag=ochre  hash=plum(sync)  sep=faint(rsv)
"""
import os, re, json

HERE = os.path.dirname(os.path.abspath(__file__))
# path to any acidcat audio-anatomy page whose <head>/style + theme toggle we reuse verbatim.
# override with WAV_TEMPLATE; default assumes a local checkout of hed0rah.github.io alongside.
WAV = os.environ.get("WAV_TEMPLATE", os.path.expanduser("~/hed0rah.github.io/audio_files_anatomy/wav-anatomy.html"))

wav = open(WAV).read()
HEAD = wav[wav.index("<!DOCTYPE html>"):wav.index("</head>") + len("</head>")]
# the theme toggle button + its script, verbatim from the tail
THEME = wav[wav.rindex('<button class="theme-toggle"'):wav.rindex("</script>") + len("</script>")]

# char-aware renderer: same interaction model as the audio pages, cells hold chars.
BUILD_JS = r"""
(function(){
  var KINDS={sync:"hash",enum:"value",flag:"flag",rsv:"separator"};
  function build(mountId, chars, fields){
    var mount=document.getElementById(mountId);
    var N=chars.length, owner=new Array(N);
    fields.forEach(function(f,fi){for(var i=f.r[0];i<=f.r[1];i++) owner[i]=fi;});
    var diagram=document.createElement("div"); diagram.className="dbytes";
    chars.forEach(function(ch,i){
      var f=fields[owner[i]];
      var col=document.createElement("div"); col.className="bcol";
      var off=document.createElement("div"); off.className="off"; off.textContent=i; col.appendChild(off);
      var cell=document.createElement("div"); cell.className="bcell k-"+f.k; cell.dataset.idx=i;
      if(i===f.r[0]) cell.classList.add("fstart");
      cell.textContent=ch; col.appendChild(cell); diagram.appendChild(col);
    });
    var list=document.createElement("div"); list.className="fields";
    var aside=document.createElement("aside"); aside.className="detail";
    aside.innerHTML="<div class='dl'><span>segment detail</span><span class='kind'></span></div>"+
      "<h3>Hover a segment or char</h3><div class='dc'>"+N+" chars</div>"+
      "<p>Hover any segment row or character to light it and read the decode. Click to pin.</p><div class='dn'></div>";
    var det={t:aside.querySelector("h3"),c:aside.querySelector(".dc"),b:aside.querySelector("p"),n:aside.querySelector(".dn"),kind:aside.querySelector(".kind")};
    var cells=[].slice.call(diagram.querySelectorAll("[data-idx]")), rows=[];
    function light(a,b){cells.forEach(function(c){var i=+c.dataset.idx;c.classList.toggle("hi",i>=a&&i<=b);});}
    function clearHi(){cells.forEach(function(c){c.classList.remove("hi");});}
    function rl(f){return "chars "+f.r[0]+(f.r[1]>f.r[0]?"-"+f.r[1]:"");}
    function show(f){det.t.textContent=f.label;det.c.textContent=rl(f)+"  =  "+f.val;det.b.textContent=f.body;det.n.textContent=f.note||"";det.kind.textContent=KINDS[f.k];}
    function activeRow(){return list.querySelector(".field.active");}
    function cue(fi){rows.forEach(function(r){r.classList.remove("cued");});rows[fi].classList.add("cued");light(fields[fi].r[0],fields[fi].r[1]);show(fields[fi]);}
    function restore(){rows.forEach(function(r){r.classList.remove("cued");});var a=activeRow();if(a){var fi=+a.dataset.fi;light(fields[fi].r[0],fields[fi].r[1]);show(fields[fi]);}else clearHi();}
    function pin(fi){var was=rows[fi].classList.contains("active");rows.forEach(function(r){r.classList.remove("active");});if(was){clearHi();return;}rows[fi].classList.add("active");light(fields[fi].r[0],fields[fi].r[1]);show(fields[fi]);}
    fields.forEach(function(f,fi){
      var row=document.createElement("div"); row.className="field"; row.dataset.fi=fi;
      var lab=f.r[0]+(f.r[1]>f.r[0]?"-"+f.r[1]:"");
      row.innerHTML="<span class='fb'>"+lab+"</span><span class='fn'>"+f.label+"</span><span class='fv k-"+f.k+"'>"+f.val+"</span>";
      row.addEventListener("mouseenter",function(){cue(fi);});
      row.addEventListener("click",function(){pin(fi);});
      rows.push(row); list.appendChild(row);
    });
    cells.forEach(function(c){var fi=owner[+c.dataset.idx];c.addEventListener("mouseenter",function(){cue(fi);});c.addEventListener("click",function(){pin(fi);});});
    var left=document.createElement("div"); left.className="left"; left.appendChild(diagram); left.appendChild(list);
    var dcol=document.createElement("div"); dcol.className="detailcol"; dcol.appendChild(aside);
    var block=document.createElement("div"); block.className="block"; block.appendChild(left); block.appendChild(dcol);
    block.addEventListener("mouseleave",restore); mount.appendChild(block);
    var maxH=aside.scrollHeight; fields.forEach(function(f){show(f); if(aside.scrollHeight>maxH) maxH=aside.scrollHeight;});
    det.t.textContent="Hover a segment or char"; det.c.textContent=N+" chars";
    det.b.textContent="Hover any segment row or character to light it and read the decode. Click to pin."; det.n.textContent="";
    dcol.style.minHeight=(maxH+6)+"px";
  }
  window.__ja4build=build;
})();
"""

# each field: [label, start, end, kind(value|flag|hash|sep), body, note]
K = {"value": "enum", "flag": "flag", "hash": "sync", "sep": "rsv"}

PAGES = [
  dict(id="ja4", title="JA4 Anatomy", family="JA4", layer="TLS ClientHello",
       fp="t13d1516h2_8daaf6152771_02713d6af862",
       lede="JA4 fingerprints the <b>TLS ClientHello</b>, and through it the client's TLS library. A decoded prefix (protocol, version, SNI flag, counts, ALPN) then two truncated SHA-256 hashes over <b>sorted</b> lists. Sorting is why Chrome's extension-order randomisation broke JA3 but not JA4.",
       fields=[
         ["protocol",0,0,"value","t = TCP. q = QUIC, d = DTLS.",""],
         ["tls version",1,2,"value","Highest version from supported_versions. 13 = TLS 1.3.",""],
         ["sni",3,3,"flag","d = SNI present (a domain). i = none (connecting to an IP).",""],
         ["cipher count",4,5,"value","Number of cipher suites offered, GREASE excluded.",""],
         ["extension count",6,7,"value","Number of extensions. Counts SNI and ALPN, GREASE excluded.","the count includes SNI+ALPN even though the hash below excludes them."],
         ["alpn",8,9,"value","First and last character of the first ALPN value. 00 = none.",""],
         ["sep",10,10,"sep","Field separator.",""],
         ["cipher hash",11,22,"hash","sha256[:12] of the sorted cipher list.",""],
         ["sep",23,23,"sep","Field separator.",""],
         ["extension hash",24,35,"hash","sha256[:12] of the sorted extensions joined with the signature algorithms (in order).","SNI and ALPN are removed here despite being counted in the prefix."],
       ]),
  dict(id="ja4s", title="JA4S Anatomy", family="JA4S", layer="TLS ServerHello",
       fp="t130200_1301_a56c5b993250",
       lede="JA4S fingerprints the <b>TLS ServerHello</b>: the server's stack and the choices it made. Because a malware family's C2 servers share a TLS config, JA4S clusters them: this example is a published Sliver C2 value.",
       fields=[
         ["protocol",0,0,"value","t = TCP, q = QUIC.",""],
         ["tls version",1,2,"value","Server-chosen TLS version. 13 = TLS 1.3.",""],
         ["extension count",3,4,"value","Number of ServerHello extensions.",""],
         ["alpn",5,6,"value","Server-selected ALPN, first+last char. 00 = none.",""],
         ["sep",7,7,"sep","Field separator.",""],
         ["chosen cipher",8,11,"value","The single cipher suite the server selected, as 4 hex.","1301 = TLS_AES_128_GCM_SHA256."],
         ["sep",12,12,"sep","Field separator.",""],
         ["extension hash",13,24,"hash","sha256[:12] of the ServerHello extension list, in order.",""],
       ]),
  dict(id="ja4h", title="JA4H Anatomy", family="JA4H", layer="HTTP request",
       fp="ge11cr08enus_1a2bf39c0d4e_7c3e1a9b2f5d_e4a1c8b60f23",
       lede="JA4H fingerprints the <b>HTTP request</b>. A decoded prefix (method, version, cookie/referer flags, header count, language) then three hashes over header order and cookies. The hash values here are illustrative; the structure is exact. Header <b>order</b> feeds hash b, which is why a wire-accurate reader must not go through a header map.",
       fields=[
         ["method",0,1,"value","HTTP method, first two chars lowercased. ge = GET, po = POST.",""],
         ["version",2,3,"value","HTTP version. 11 = 1.1, 20 = h2, 30 = h3.",""],
         ["cookie",4,4,"flag","c = a Cookie header is present, n = none.",""],
         ["referer",5,5,"flag","r = a Referer header is present, n = none.",""],
         ["header count",6,7,"value","Number of headers, excluding Cookie and Referer.",""],
         ["accept-language",8,11,"value","First 4 characters of the first Accept-Language value. 0000 = none.","en-US becomes enus."],
         ["sep",12,12,"sep","Field separator.",""],
         ["header hash",13,24,"hash","sha256[:12] of the header names in order, excluding Cookie and Referer.",""],
         ["sep",25,25,"sep","Field separator.",""],
         ["cookie-name hash",26,37,"hash","sha256[:12] of the sorted cookie names. 0*12 = no cookies.",""],
         ["sep",38,38,"sep","Field separator.",""],
         ["cookie-value hash",39,50,"hash","sha256[:12] of the sorted cookie name=value pairs.",""],
       ]),
  dict(id="ja4t", title="JA4T Anatomy", family="JA4T", layer="TCP SYN",
       fp="64240_2-1-3-1-1-4_1460_8",
       lede="JA4T fingerprints the <b>TCP SYN</b>, which is to say the OS TCP stack. It is invisible to a socket (the SYN is gone by accept()), so ja4-loko reads it with eBPF. This example is Windows; the option ORDER is the OS tell.",
       fields=[
         ["window",0,4,"value","TCP window size advertised in the SYN.","Windows 64240, Linux/mac 65535."],
         ["sep",5,5,"sep","Field separator.",""],
         ["options",6,16,"value","TCP option kinds in wire order, hyphen-joined.","2=MSS 4=SACK-perm 8=timestamps 1=NOP 3=window-scale 0=EOL/pad. Windows 2-1-3-1-1-4, Linux 2-4-8-1-3."],
         ["sep",17,17,"sep","Field separator.",""],
         ["mss",18,21,"value","Maximum segment size from the MSS option.",""],
         ["sep",22,22,"sep","Field separator.",""],
         ["window scale",23,23,"value","Shift count from the window-scale option.",""],
       ]),
  dict(id="ja4x", title="JA4X Anatomy", family="JA4X", layer="X.509 certificate",
       fp="2166164053c1_2166164053c1_30d204a01551",
       lede="JA4X fingerprints <b>how an X.509 certificate is generated</b>: the structure of its issuer, subject and extensions, not their values. It catches tooling that randomises cert contents but not cert shape: this is a published Cobalt Strike value.",
       fields=[
         ["issuer hash",0,11,"hash","sha256[:12] of the issuer RDN OIDs, in order. 0*12 = absent (self-signed leaf).",""],
         ["sep",12,12,"sep","Field separator.",""],
         ["subject hash",13,24,"hash","sha256[:12] of the subject RDN OIDs, in order.","equal to the issuer hash here, because it is self-issued."],
         ["sep",25,25,"sep","Field separator.",""],
         ["extension hash",26,37,"hash","sha256[:12] of the certificate extension OIDs, in order.",""],
       ]),
  dict(id="ja4l", title="JA4L Anatomy", family="JA4L", layer="latency + TTL",
       fp="1424_64",
       lede="JA4L captures <b>connection latency and TTL</b>. Latency is derived from handshake packet timing; TTL is read from the IP header. It is the one member you cannot rewrite, because latency is physics rather than a field, which is why it is the hard edge of cross-layer coherence.",
       fields=[
         ["latency",0,3,"value","One-way latency estimate in microseconds (half the handshake delta).",""],
         ["sep",4,4,"sep","Field separator.",""],
         ["ttl",5,6,"value","Observed IP TTL. Initial values 64 (Linux/mac), 128 (Windows), 255 (network gear) minus hops.","64 here, minus 0 hops."],
       ]),
  dict(id="ja4ssh", title="JA4SSH Anatomy", family="JA4SSH", layer="SSH session",
       fp="c76s76_c71s59_c0s70",
       lede="JA4SSH fingerprints an <b>encrypted SSH session</b> over a 200-packet window: packet-length modes, counts and bare-ACK counts per side. It reads behaviour, not identity: this example is a reverse shell, betrayed by the ACKs flipping to the server (c0s70).",
       fields=[
         ["length modes",0,5,"value","Mode of client / server payload lengths over the window.","c=client s=server; 76 = chacha20-poly1305 double-padded."],
         ["sep",6,6,"sep","Field separator.",""],
         ["packet counts",7,12,"value","Client / server packet counts in the window.",""],
         ["sep",13,13,"sep","Field separator.",""],
         ["ack counts",14,18,"value","Client / server bare-ACK counts. Server-heavy = the server is typing = reverse shell.",""],
       ]),
]

def js_fields(fields):
    out=[]
    for label,s,e,kind,body,note in fields:
        out.append({"label":label,"k":K[kind],"r":[s,e],"val":"".join(PAGE_FP[s:e+1]),"body":body,"note":note})
    return out

def nav(active):
    links=[]
    for p in PAGES:
        cls=' class="on"' if p["id"]==active else ''
        links.append('<a href="%s.html"%s>%s</a>'%(p["id"],cls,p["family"]))
    return '<nav class="fpnav">'+'<a href="index.html">index</a>'+"".join(links)+'</nav>'

def render(p):
    global PAGE_FP
    PAGE_FP=list(p["fp"])
    head=re.sub(r"<title>.*?</title>", "<title>ja4-loko / %s</title>"%p["id"], HEAD, count=1, flags=re.S)
    fields=json.dumps(js_fields(p["fields"]))
    strip=[("family",p["family"]),("layer",p["layer"]),("chars",str(len(p["fp"]))),("segments",str(sum(1 for f in p["fields"] if f[3]!="sep")))]
    stripdivs="".join('<div>%s <b>%s</b></div>'%(k,v) for k,v in strip)
    body="""<body>
<div class="sheet">
  %s
  <div class="head">
    <div class="row">
      <div class="title"><div class="sysmark">JA4-LOKO . JA4+ FINGERPRINT REFERENCE</div><h1>%s</h1></div>
      <div class="stamp"><b>%s</b>%s<br>rev 2026.07</div>
    </div>
    <div class="strip">%s</div>
  </div>
  <div class="intro">
  <p class="lede">%s <b>Hover</b> a segment or character to light it and read the decode; <b>click</b> to pin. Color marks kind.</p>
  <aside class="sig" aria-label="color key"><div class="legrows">
    <div class="row"><span class="sw dark k-enum">blue</span><span class="swsep">&#8594;</span><span class="sw light k-enum">value</span></div>
    <div class="row"><span class="sw dark k-flag">ochre</span><span class="swsep">&#8594;</span><span class="sw light k-flag">flag</span></div>
    <div class="row"><span class="sw dark k-sync">plum</span><span class="swsep">&#8594;</span><span class="sw light k-sync">hash</span></div>
    <div class="row"><span class="sw dark k-rsv">faint</span><span class="swsep">&#8594;</span><span class="sw light k-rsv">separator</span></div>
  </div><div class="siglabel">color key</div></aside>
  </div>
  <div class="sec">%s</div>
  <p class="note">The fingerprint, character by character. %d characters, %d segments.</p>
  <div id="fp"></div>
  <footer><span>ja4-loko / %s anatomy</span><span>%s</span><span><a href="https://github.com/FoxIO-LLC/ja4">FoxIO JA4+</a> &middot; <a href="https://hed0rah.github.io">hed0rah</a></span></footer>
</div>
<script>%s
__ja4build("fp", %s, %s);
</script>
%s
</body>
</html>
""" % (nav(p["id"]), p["title"], p["family"], p["layer"], stripdivs, p["lede"], p["family"],
       len(p["fp"]), sum(1 for f in p["fields"] if f[3]!="sep"), p["id"], p["fp"],
       BUILD_JS, json.dumps(list(p["fp"])), fields, THEME)
    open(os.path.join(HERE,p["id"]+".html"),"w").write(head+"\n"+body)
    return len(p["fp"])

# a small extra CSS rule for the per-page nav, appended into the reused head
NAVCSS = "<style>.fpnav{display:flex;flex-wrap:wrap;gap:0.1rem;margin-bottom:1.2rem;font-size:0.62rem;letter-spacing:0.12em;text-transform:uppercase}.fpnav a{padding:0.35rem 0.7rem;border:1px solid var(--line);color:var(--soft);border-right:none}.fpnav a:last-child{border-right:1px solid var(--line)}.fpnav a:hover{color:var(--enum);border-color:var(--enum)}.fpnav a.on{color:var(--paper);background:var(--enum);border-color:var(--enum)}</style>"
HEAD = HEAD.replace("</head>", NAVCSS+"</head>")

for p in PAGES:
    n=render(p)
    print("wrote %s.html (%d chars, %d segments)"%(p["id"], n, sum(1 for f in p["fields"] if f[3]!="sep")))

# index
idx_head=re.sub(r"<title>.*?</title>", "<title>ja4-loko / JA4+ anatomy</title>", HEAD, count=1, flags=re.S)
cards="".join(
  '<a class="fpcard" href="%s.html"><span class="fam">%s</span><span class="lay">%s</span><code>%s</code></a>'%(p["id"],p["family"],p["layer"],p["fp"])
  for p in PAGES)
idx_body="""<body><div class="sheet">
  <div class="head"><div class="row"><div class="title"><div class="sysmark">JA4-LOKO . JA4+ FINGERPRINT REFERENCE</div><h1>JA4+ Anatomy</h1></div><div class="stamp"><b>the family</b>byte by byte<br>rev 2026.07</div></div>
  <div class="strip"><div>members <b>7</b></div><div>style <b>hover anatomy</b></div><div>spec <b>FoxIO JA4+</b></div><div>tool <b>loko-decode</b></div></div></div>
  <p class="lede">Each member of the JA4+ suite, drawn like a byte header: the fingerprint string is the data, each segment a field. Pick one. The <code>loko-decode</code> tool does the same decode on the command line.</p>
  <div class="sec">members</div>
  <div class="fpgrid">%s</div>
  <footer><span>ja4-loko / JA4+ anatomy</span><span>JA4 . JA4S . JA4H . JA4T . JA4L . JA4X . JA4SSH</span><span><a href="https://hed0rah.github.io">hed0rah</a></span></footer>
</div>%s</body></html>""" % (cards, THEME)
IDXCSS="<style>.fpgrid{display:grid;grid-template-columns:repeat(auto-fill,minmax(15rem,1fr));gap:0.8rem;margin-top:0.6rem}.fpcard{display:flex;flex-direction:column;gap:0.3rem;border:1px solid var(--line);background:var(--panel);padding:0.9rem 1rem}.fpcard:hover{border-color:var(--enum)}.fpcard .fam{font-size:1rem;font-weight:500;color:var(--ink)}.fpcard .lay{font-size:0.62rem;letter-spacing:0.14em;text-transform:uppercase;color:var(--faint)}.fpcard code{font-size:0.66rem;color:var(--enum);word-break:break-all;margin-top:0.2rem}</style>"
idx_head=idx_head.replace("</head>", IDXCSS+"</head>")
open(os.path.join(HERE,"index.html"),"w").write(idx_head+"\n"+idx_body)
print("wrote index.html")
