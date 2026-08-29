// Command ja4-loko runs the fingerprinting web server.
//
//	ja4-loko -addr :8443                 # JA4 + JA4H only
//	sudo ja4-loko -addr :8443 -iface eth0  # also live JA4T via the eBPF sensor
//
// It serves HTTPS with an ephemeral self-signed cert, computes JA4 (TLS) and JA4H
// (HTTP) for every client from raw wire data, logs a JSON line per connection, and
// returns an HTML page echoing the client's own fingerprints. With -iface set, it
// loads the tc/TCX sensor and adds the transport-layer JA4T that a socket cannot see.
package main

import (
	"encoding/json"
	"flag"
	"log"
	"os"
	"time"

	"github.com/hed0rah/ja4-loko/internal/sensor"
	"github.com/hed0rah/ja4-loko/internal/server"
)

func main() {
	addr := flag.String("addr", ":8443", "listen address (TLS-over-TCP)")
	quicAddr := flag.String("quic", "", "UDP address to fingerprint QUIC clients on (JA4 q); empty = disabled")
	iface := flag.String("iface", "", "interface for the eBPF JA4T sensor (empty = disabled; requires root)")
	intelCSV := flag.String("intel", "", "path to a FoxIO ja4plus-mapping.csv to merge into the known-fingerprint catalog")
	collect := flag.String("collect", "", "directory to bank each unique client's raw ClientHello (keyed by JA4): the replay corpus")
	proxy := flag.String("proxy", "", "reverse-proxy mode: forward requests to this backend URL (e.g. http://127.0.0.1:8080) and inject X-JA4/X-JA4H into the forwarded request (h1 only)")
	proxyFooter := flag.Bool("proxy-footer", false, "in -proxy mode, also splice a visible JA4 footer into text/html responses (demo)")
	passthrough := flag.String("passthrough", "", "transparent TLS-passthrough mode: fingerprint the ClientHello, then splice the raw stream to this host:port (e.g. 127.0.0.1:443) WITHOUT terminating TLS; the backend keeps its own certs/vhosts")
	proxyProto := flag.Bool("proxy-proto", false, "in -passthrough mode, prepend a PROXY protocol v2 header (real client IP + JA4 TLV) to the backend connection")
	onlyHost := flag.String("only", "", "log/collect only connections whose TLS SNI equals this host (others still pass through); scopes to one vhost")
	flag.Parse()

	logger := log.New(os.Stdout, "", log.LstdFlags)

	var src server.TCPSource
	if *iface != "" {
		sen, err := sensor.Attach(*iface)
		if err != nil {
			logger.Fatalf("ja4t sensor: %v", err)
		}
		defer sen.Close()
		src = sen
		logger.Printf("transport sensor attached (tc clsact, JA4T/JA4TS/JA4L/JA4LS) on %s", *iface)
		go reportAbandoned(sen, logger)
	}

	srv, err := server.New(*addr, src, logger)
	if err != nil {
		logger.Fatalf("init: %v", err)
	}
	if *collect != "" {
		if err := os.MkdirAll(*collect, 0o755); err != nil {
			logger.Fatalf("collect dir: %v", err)
		}
		srv.CollectDir = *collect
		logger.Printf("collecting unique ClientHellos to %s", *collect)
	}
	if *intelCSV != "" {
		f, err := os.Open(*intelCSV)
		if err != nil {
			logger.Fatalf("intel csv: %v", err)
		}
		if err := srv.Catalog.LoadCSV(f); err != nil {
			logger.Fatalf("intel csv: %v", err)
		}
		f.Close()
		logger.Printf("loaded known-fingerprint catalog from %s", *intelCSV)
	}
	srv.OnlyHost = *onlyHost
	if *proxy != "" && *passthrough != "" {
		logger.Fatalf("choose one of -proxy (terminate) or -passthrough (splice), not both")
	}
	if *proxy != "" {
		srv.SetProxy(*proxy, *proxyFooter)
		logger.Printf("reverse-proxy mode: forwarding to %s (h1 only; injecting X-JA4/X-JA4H into the backend request)", *proxy)
	}
	if *passthrough != "" {
		srv.SetPassthrough(*passthrough, *proxyProto)
		pp := ""
		if *proxyProto {
			pp = " (+PROXY protocol v2)"
		}
		logger.Printf("passthrough mode: splicing to %s%s without terminating TLS", *passthrough, pp)
	}
	if *onlyHost != "" {
		logger.Printf("scoped to SNI = %s (other vhosts pass through unlogged)", *onlyHost)
	}
	if *quicAddr != "" {
		go func() {
			if err := srv.ServeQUIC(*quicAddr); err != nil {
				logger.Printf("quic: %v", err)
			}
		}()
	}
	if err := srv.ListenAndServe(); err != nil {
		logger.Fatalf("serve: %v", err)
	}
}

// sweepInterval is how often abandoned handshakes are reported. The stack's first
// SYN-ACK retransmit lands about a second after the original, so anything longer
// than that is only about how promptly you want to hear.
const sweepInterval = 30 * time.Second

// reportAbandoned logs the handshakes that were answered but never completed. They
// never reach TLS, so they produce no connection record of their own: without this
// they are invisible to everything downstream, which is exactly what a host scanner
// counts on.
func reportAbandoned(sen *sensor.Sensor, logger *log.Logger) {
	for range time.Tick(sweepInterval) {
		for _, a := range sen.Sweep() {
			b, err := json.Marshal(struct {
				Time  time.Time `json:"time"`
				Event string    `json:"event"`
				Peer  string    `json:"peer"`
				JA4T  string    `json:"ja4t,omitempty"`
				JA4TS string    `json:"ja4ts,omitempty"`
				TTL   uint8     `json:"ttl,omitempty"`
			}{time.Now().UTC(), "abandoned_handshake", a.Peer.String(), a.JA4T, a.JA4TS, a.TTL})
			if err == nil {
				logger.Println(string(b))
			}
		}
	}
}
