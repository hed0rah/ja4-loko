// Command loko-decode decodes a JA4+ fingerprint into its labeled parts. It reads
// fingerprints from the command line or, if none are given, one per line from stdin.
//
//	loko-decode t13d1516h2_8daaf6152771_02713d6af862
//	echo t13d1516h2_8daaf6152771_02713d6af862 | loko-decode
//	loko-decode < fingerprints.txt
//
// It recognises JA4, JA4S, JA4H, JA4T/JA4TS, JA4L, JA4X and JA4SSH by shape.
package main

import (
	"bufio"
	"fmt"
	"os"
	"strings"

	"github.com/hed0rah/ja4-loko/internal/ja4"
)

func main() {
	args := os.Args[1:]
	if len(args) > 0 {
		exit := 0
		for _, fp := range args {
			if !emit(fp) {
				exit = 1
			}
		}
		os.Exit(exit)
	}

	sc := bufio.NewScanner(os.Stdin)
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	any := false
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		any = true
		emit(line)
	}
	if !any {
		fmt.Fprintln(os.Stderr, "usage: loko-decode <fingerprint>... | echo <fp> | loko-decode")
		os.Exit(2)
	}
}

func emit(fp string) bool {
	d, err := ja4.Decode(fp)
	if err != nil {
		fmt.Fprintf(os.Stderr, "%s\n  error: %v\n", fp, err)
		return false
	}
	fmt.Printf("%s  [%s]\n", d.Raw, d.Type)
	width := 0
	for _, s := range d.Segments {
		if len(s.Label) > width {
			width = len(s.Label)
		}
	}
	for _, s := range d.Segments {
		fmt.Printf("  %-*s  %-24s  %s\n", width, s.Label, s.Value, s.Desc)
	}
	fmt.Println()
	return true
}
