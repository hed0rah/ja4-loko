// Command loko-spoof exercises the JA4+ spoofing toolkit against a ja4-loko server.
//
//	loko-spoof -target 127.0.0.1:8443 -profile chrome        # forge JA4H (HTTP)
//	loko-spoof -target 127.0.0.1:8443 -tls chrome            # forge JA4 (TLS, uTLS)
//	loko-spoof -target 127.0.0.1:8443 -tls all               # gradient demo
//
// The JA4H path shows the HTTP layer bending to us; the JA4 path shows the TLS layer
// bending once uTLS forges the ClientHello. `-tls all` dials the server as stock Go
// and as each browser and prints the JA4 each produces, so the spoof is visible as a
// change from one fixed fingerprint to several distinct browser ones.
package main

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/hed0rah/ja4-loko/spoof"
)

func main() {
	target := flag.String("target", "127.0.0.1:8443", "ja4-loko server host:port")
	profile := flag.String("profile", "chrome", "JA4H (HTTP) profile to imitate")
	tlsProfile := flag.String("tls", "", "JA4 (TLS) browser to forge via uTLS; 'all' or 'list' also accepted")
	replayFile := flag.String("replay", "", "replay a captured raw ClientHello (.bin from ja4-loko -collect) byte-faithfully")
	replayURL := flag.String("url", "", "with -replay: hit ANY https target with a plain GET <path> (real domains); prints status + CDN headers")
	replayUA := flag.String("ua", "", "with -replay -url: User-Agent to send (e.g. a log canary like ja4-loko-canary/1)")
	authority := flag.String("authority", "", "Host/SNI value (default: target host; use a domain for TLS)")
	flag.Parse()

	if *replayFile != "" {
		if *replayURL != "" {
			runReplayGet(*target, *replayFile, *authority, *replayURL, *replayUA)
		} else {
			runReplay(*target, *replayFile, *authority)
		}
		return
	}
	if *tlsProfile != "" {
		runTLS(*target, *tlsProfile, defaultAuthority(*authority, "example.com"))
		return
	}
	runHTTP(*target, *profile, *authority)
}

func runTLS(target, which, authority string) {
	switch which {
	case "list":
		fmt.Println("TLS profiles:", strings.Join(spoof.BrowserProfiles(), ", "))
		return
	case "all":
		fmt.Printf("%-12s %s\n", "profile", "observed JA4 (TLS)")
		if obs, err := spoof.StockJA4(target, authority); err == nil {
			fmt.Printf("%-12s %s   <- Go stdlib control\n", "go-stock", obs.JA4)
		} else {
			fmt.Printf("%-12s error: %v\n", "go-stock", err)
		}
		for _, b := range spoof.BrowserProfiles() {
			obs, err := spoof.SpoofJA4(target, b, authority)
			if err != nil {
				fmt.Printf("%-12s error: %v\n", b, err)
				continue
			}
			fmt.Printf("%-12s %s\n", b, obs.JA4)
		}
		return
	}

	obs, err := spoof.SpoofJA4(target, which, authority)
	if err != nil {
		fmt.Fprintf(os.Stderr, "spoof: %v\n", err)
		os.Exit(1)
	}
	fmt.Printf("TLS profile    %s\n", which)
	fmt.Printf("JA4  observed  %s\n", obs.JA4)
	fmt.Printf("JA4H observed  %s\n", obs.JA4H)
	if obs.JA4T != "" {
		fmt.Printf("JA4T observed  %s   (transport layer, from the eBPF sensor)\n", obs.JA4T)
	}
}

func runHTTP(target, which, authority string) {
	if which == "list" {
		names := make([]string, 0, len(spoof.Profiles))
		for n := range spoof.Profiles {
			names = append(names, n)
		}
		sort.Strings(names)
		fmt.Println("HTTP profiles:", strings.Join(names, ", "))
		return
	}
	p, ok := spoof.Profiles[which]
	if !ok {
		fmt.Fprintf(os.Stderr, "unknown profile %q (try -profile list)\n", which)
		os.Exit(2)
	}
	intended, obs, err := spoof.VerifyJA4H(target, p, authority)
	if err != nil {
		fmt.Fprintf(os.Stderr, "verify: %v\n", err)
		os.Exit(1)
	}
	match := intended == obs.JA4H
	fmt.Printf("profile        %s\n", p.Name)
	fmt.Printf("JA4H intended  %s\n", intended)
	fmt.Printf("JA4H observed  %s   %s\n", obs.JA4H, mark(match))
	fmt.Printf("JA4  observed  %s   (TLS = Go's fingerprint; use -tls to forge it)\n", obs.JA4)
	if !match {
		os.Exit(1)
	}
}

func runReplay(target, file, authority string) {
	obs, err := spoof.ReplayRaw(target, file, authority)
	if err != nil {
		fmt.Fprintf(os.Stderr, "replay: %v\n", err)
		os.Exit(1)
	}
	fmt.Printf("replayed       %s\n", filepath.Base(file))
	// corpus files are named by JA4, so we can self-verify the replay reproduced it
	want := strings.TrimSuffix(filepath.Base(file), ".bin")
	verdict := ""
	if strings.HasPrefix(want, "t") || strings.HasPrefix(want, "q") {
		if obs.JA4 == want {
			verdict = "   MATCH (reproduced the banked JA4)"
		} else {
			verdict = "   (corpus JA4: " + want + ")"
		}
	}
	fmt.Printf("JA4  observed  %s%s\n", obs.JA4, verdict)
	fmt.Printf("JA4H observed  %s\n", obs.JA4H)
	if obs.JA4T != "" {
		fmt.Printf("JA4T observed  %s   (transport layer, from the eBPF sensor)\n", obs.JA4T)
	}
}

// runReplayGet wears a captured fingerprint at an arbitrary https target (a real
// domain) and reports the response: the "test a JA4 mitigation" path.
func runReplayGet(target, file, authority, path, ua string) {
	status, hdr, err := spoof.ReplayRawGet(target, file, authority, path, ua)
	if err != nil {
		fmt.Fprintf(os.Stderr, "replay-get: %v\n", err)
		os.Exit(1)
	}
	fmt.Printf("replayed %s  ->  %s%s\n", filepath.Base(file), target, path)
	if ua != "" {
		fmt.Printf("User-Agent sent: %s\n", ua)
	}
	fmt.Printf("HTTP %s\n", status)
	for _, k := range []string{"server", "x-akamai-cache-status", "akamai-grn", "cf-ray", "content-type", "content-length"} {
		if v, ok := hdr[k]; ok {
			fmt.Printf("  %s: %s\n", k, v)
		}
	}
}

func defaultAuthority(v, fallback string) string {
	if v == "" {
		return fallback
	}
	return v
}

func mark(ok bool) string {
	if ok {
		return "MATCH"
	}
	return "MISMATCH"
}
