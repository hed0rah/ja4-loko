package intel

import (
	"strings"
	"testing"
)

func TestBuiltinLookup(t *testing.T) {
	c := Builtin()
	m := c.Lookup("t13d190900_9dc949149365_97f8aa674fd9")
	if len(m) != 1 || m[0].Name != "Sliver" {
		t.Fatalf("expected Sliver match, got %+v", m)
	}
	if len(c.Lookup("t13d141000_cbb2034c60b8_e7c285222651")) != 0 {
		t.Error("stock Go JA4 should not match anything")
	}
	if len(c.Lookup("")) != 0 {
		t.Error("empty fingerprint should not match")
	}
}

func TestLoadCSV(t *testing.T) {
	csv := "Application,Library,Device,OS,ja4,ja4s,ja4h,ja4x,ja4t,ja4tscan,Notes\n" +
		"TestMal,,,,t13d141000_cbb2034c60b8_e7c285222651,,,,,,demo\n"
	c := Builtin()
	if err := c.LoadCSV(strings.NewReader(csv)); err != nil {
		t.Fatal(err)
	}
	m := c.Lookup("t13d141000_cbb2034c60b8_e7c285222651")
	if len(m) != 1 || m[0].Name != "TestMal" || m[0].Kind != "ja4" {
		t.Fatalf("expected TestMal ja4 match, got %+v", m)
	}
}
