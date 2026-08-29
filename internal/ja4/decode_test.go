package ja4

import "testing"

// TestDecodeType checks that each family member is identified by shape, using real
// published fingerprints (FoxIO README / our own output).
func TestDecodeType(t *testing.T) {
	cases := map[string]string{
		"t13d1516h2_8daaf6152771_02713d6af862":   "JA4",
		"q13d0312h3_55b375c5d22e_06cda9e17597":   "JA4",
		"t130200_1301_a56c5b993250":              "JA4S",
		"ge11cn060000_4e59edc1297a_4da5efaf0cbd": "JA4H",
		"64240_2-1-3-1-1-4_1460_8":               "JA4T",
		"2166164053c1_2166164053c1_30d204a01551": "JA4X",
		"000000000000_4f24da86fad6_bf0f0589fc03": "JA4X",
		"c76s76_c71s59_c0s70":                    "JA4SSH",
		"1424_64":                                "JA4L",
	}
	for fp, want := range cases {
		d, err := Decode(fp)
		if err != nil {
			t.Errorf("%s: %v", fp, err)
			continue
		}
		if d.Type != want {
			t.Errorf("%s: got type %s, want %s", fp, d.Type, want)
		}
	}
}

func TestDecodeJA4Segments(t *testing.T) {
	d, err := Decode("t13d1516h2_8daaf6152771_02713d6af862")
	if err != nil {
		t.Fatal(err)
	}
	if len(d.Segments) != 8 {
		t.Fatalf("want 8 segments, got %d", len(d.Segments))
	}
	// spot-check the decoded prefix fields
	want := map[string]string{"protocol": "t", "sni": "d", "cipher count": "15", "extension count": "16", "alpn": "h2"}
	got := map[string]string{}
	for _, s := range d.Segments {
		got[s.Label] = s.Value
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("segment %q = %q, want %q", k, got[k], v)
		}
	}
}

func TestDecodeReject(t *testing.T) {
	for _, bad := range []string{"", "not a fingerprint", "xyz_123"} {
		if _, err := Decode(bad); err == nil {
			t.Errorf("expected error for %q", bad)
		}
	}
}
