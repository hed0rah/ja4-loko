package ja4

import "testing"

// TestTCPOptionsRoundTrip builds option bytes from the ground-truth OS TCPParams,
// parses them back, and checks the JA4T survives. This validates that the crafter's
// wire options and the sensor's parse agree with the fingerprint.
func TestTCPOptionsRoundTrip(t *testing.T) {
	cases := map[string]TCPParams{
		"windows": {64240, []uint8{2, 1, 3, 1, 1, 4}, 1460, 8},
		"ubuntu":  {65535, []uint8{2, 4, 8, 1, 3}, 1460, 8},
		"macos":   {65535, []uint8{2, 1, 3, 1, 1, 8, 4, 0, 0}, 1460, 6},
	}
	for name, p := range cases {
		opts, err := BuildTCPOptions(p)
		if err != nil {
			t.Fatalf("%s: build: %v", name, err)
		}
		got := ParseTCPOptions(opts)
		got.Window = p.Window // window is not carried in the option bytes
		if JA4T(got) != JA4T(p) {
			t.Errorf("%s: round-trip JA4T mismatch\n  built %d bytes\n  got  %s\n  want %s",
				name, len(opts), JA4T(got), JA4T(p))
		}
		// options length must be a multiple of 4 (a valid TCP data offset)
		if len(opts)%4 != 0 {
			t.Errorf("%s: option bytes = %d, not a multiple of 4", name, len(opts))
		}
	}
}
