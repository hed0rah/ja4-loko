// Command loko-tcspoof attaches the JA4T egress rewriter to an interface and forges
// the window / MSS / window-scale of outbound SYNs to match an OS profile. It stays
// running (the attachment is removed when it exits), so start it, then make
// connections from the same host and observe the forged JA4T on the receiving side.
//
//	sudo loko-tcspoof -iface eth0 -profile windows
//
// Phase A forges option VALUES only, not option ORDER; the option-kind sequence
// still reflects the host's real TCP stack. That residual is intentional and is the
// coherence signal the whitepaper measures. Requires root.
package main

import (
	"flag"
	"fmt"
	"os"
	"os/signal"
	"sort"
	"strings"
	"syscall"

	"github.com/hed0rah/ja4-loko/internal/ja4"
	"github.com/hed0rah/ja4-loko/internal/tcspoof"
	"github.com/hed0rah/ja4-loko/spoof"
)

func main() {
	iface := flag.String("iface", "", "interface to attach egress rewriter to (required)")
	profile := flag.String("profile", "windows", "OS profile to forge (windows|ubuntu|macos)")
	full := flag.Bool("order", false, "Phase B: also forge the option order (resizes the SYN)")
	flag.Parse()

	if *profile == "list" {
		names := spoof.OSProfileNames()
		sort.Strings(names)
		fmt.Println("profiles:", strings.Join(names, ", "))
		return
	}
	if *iface == "" {
		fmt.Fprintln(os.Stderr, "usage: sudo loko-tcspoof -iface <iface> -profile windows")
		os.Exit(2)
	}
	params, ok := spoof.OSProfiles[*profile]
	if !ok {
		fmt.Fprintf(os.Stderr, "unknown profile %q (try -profile list)\n", *profile)
		os.Exit(2)
	}

	r, err := tcspoof.Attach(*iface, params, *full)
	if err != nil {
		fmt.Fprintf(os.Stderr, "attach: %v\n", err)
		os.Exit(1)
	}
	defer r.Close()

	fmt.Printf("JA4T egress rewriter attached on %s\n", *iface)
	if *full {
		fmt.Printf("Phase B: forging full JA4T (incl. option order) toward %s = %s\n", *profile, ja4.JA4T(params))
	} else {
		fmt.Printf("Phase A: forging window/mss/wscale toward %s target %s\n", *profile, ja4.JA4T(params))
		fmt.Println("note: Phase A keeps the host option order. pass -order for Phase B.")
	}
	fmt.Println("Ctrl-C to detach.")

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	<-sig
	fmt.Println("\ndetaching")
}
