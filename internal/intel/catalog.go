// Package intel holds a small curated catalog of known malware / C2 / tooling JA4+
// fingerprints and looks up observed fingerprints against it. The built-in set is
// taken from FoxIO's ja4plus-mapping.csv and public research writeups (see
// whitepaper/research-notes.md); it is a starter, not an exhaustive feed.
//
// A larger feed can be layered on with LoadCSV (FoxIO's ja4plus-mapping.csv format).
package intel

import (
	"encoding/csv"
	"io"
	"strings"
)

// Entry describes what a fingerprint is attributed to.
type Entry struct {
	Name string // application / family, e.g. "Sliver", "Cobalt Strike"
	Kind string // which fingerprint matched: ja4, ja4s, ja4h, ja4x
	Note string
}

// Catalog maps a fingerprint string to its attribution.
type Catalog struct {
	byFP map[string]Entry
}

// Match is a hit against the catalog for one of a connection's fingerprints.
type Match struct {
	Fingerprint string `json:"fingerprint"`
	Name        string `json:"name"`
	Kind        string `json:"kind"`
	Note        string `json:"note,omitempty"`
}

// Lookup returns catalog hits for any of the given fingerprints (empty ones ignored).
func (c *Catalog) Lookup(fps ...string) []Match {
	var out []Match
	for _, fp := range fps {
		if fp == "" {
			continue
		}
		if e, ok := c.byFP[fp]; ok {
			out = append(out, Match{Fingerprint: fp, Name: e.Name, Kind: e.Kind, Note: e.Note})
		}
	}
	return out
}

// LoadCSV merges entries from a FoxIO ja4plus-mapping.csv reader into the catalog.
// Header: Application,Library,Device,OS,ja4,ja4s,ja4h,ja4x,ja4t,ja4tscan,Notes.
func (c *Catalog) LoadCSV(r io.Reader) error {
	cr := csv.NewReader(r)
	cr.FieldsPerRecord = -1
	rows, err := cr.ReadAll()
	if err != nil {
		return err
	}
	for i, row := range rows {
		if i == 0 || len(row) < 8 {
			continue // header or short row
		}
		name := firstNonEmpty(row[0], row[1], row[2], row[3])
		note := ""
		if len(row) >= 11 {
			note = row[10]
		}
		for kind, col := range map[string]int{"ja4": 4, "ja4s": 5, "ja4h": 6, "ja4x": 7} {
			if fp := strings.TrimSpace(row[col]); fp != "" {
				c.byFP[fp] = Entry{Name: name, Kind: kind, Note: note}
			}
		}
	}
	return nil
}

func firstNonEmpty(vs ...string) string {
	for _, v := range vs {
		if s := strings.TrimSpace(v); s != "" {
			return s
		}
	}
	return "unknown"
}

// Builtin returns the curated catalog. Values are real published fingerprints; the
// Go-stack caveat on Sliver's middle hash is why full-string matching is used, not
// partial (a bare Go program does not collide with Sliver's full JA4).
func Builtin() *Catalog {
	c := &Catalog{byFP: map[string]Entry{}}
	add := func(fp, name, kind, note string) { c.byFP[fp] = Entry{name, kind, note} }

	// Sliver (Go C2)
	add("t13d190900_9dc949149365_97f8aa674fd9", "Sliver", "ja4", "Go C2 implant; JA4S/JA4X disambiguate from generic Go/Evilginx")
	add("t130200_1301_a56c5b993250", "Sliver", "ja4s", "Sliver C2 server ServerHello")
	add("000000000000_4f24da86fad6_bf0f0589fc03", "Sliver/Havoc", "ja4x", "shared cert-generation fingerprint")
	// Cobalt Strike
	add("t12d190800_d83cc789557e_16bbda4055b2", "Cobalt Strike", "ja4", "beacon (v4.9.1, Win10, wininet)")
	add("ge11cn060000_4e59edc1297a_4da5efaf0cbd", "Cobalt Strike", "ja4h", "beacon HTTP")
	add("2166164053c1_2166164053c1_30d204a01551", "Cobalt Strike", "ja4x", "Cat C2 cert")
	// IcedID
	add("t13d201100_2b729b4bf6f3_9e7b989ebec8", "IcedID", "ja4", "loader")
	// Qakbot / Metasploit / Pikabot
	add("2bab15409345_af684594efb4_000000000000", "Qakbot", "ja4x", "C2 cert")
	add("2bab15409345_2bab15409345_75f1b0fafedd", "Metasploit", "ja4x", "")
	add("1a59268f55e5_1a59268f55e5_795797892f9c", "Pikabot", "ja4x", "C2 cert")
	// SoftEther VPN (used by Flax Typhoon, Storm-0558) and Evilginx
	add("t13d880900_fcb5b95cb75a_b0d3b4ac2a14", "SoftEther VPN", "ja4", "seen in Flax Typhoon / Storm-0558")
	add("t13d191000_9dc949149365_e7c285222651", "Evilginx", "ja4", "phishing proxy; shares the Go-stack middle hash")

	return c
}
