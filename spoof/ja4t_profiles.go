package spoof

import "github.com/hed0rah/ja4-loko/internal/ja4"

// OSProfiles are ground-truth JA4T parameter sets for common OS TCP stacks, taken
// verbatim from FoxIO's ja4plus-mapping.csv (see whitepaper/research-notes.md). They
// are the targets the JA4T crafter emits and the egress rewriter forges, and the
// expected outputs when validating the sensor.
//
//	windows  64240_2-1-3-1-1-4_1460_8
//	ubuntu   65535_2-4-8-1-3_1460_8
//	macos    65535_2-1-3-1-1-8-4-0-0_1460_6
var OSProfiles = map[string]ja4.TCPParams{
	"windows": {Window: 64240, Options: []uint8{2, 1, 3, 1, 1, 4}, MSS: 1460, WScale: 8},
	"ubuntu":  {Window: 65535, Options: []uint8{2, 4, 8, 1, 3}, MSS: 1460, WScale: 8},
	"macos":   {Window: 65535, Options: []uint8{2, 1, 3, 1, 1, 8, 4, 0, 0}, MSS: 1460, WScale: 6},
}

// OSProfileNames returns the profile names, unsorted (callers sort if needed).
func OSProfileNames() []string {
	names := make([]string, 0, len(OSProfiles))
	for n := range OSProfiles {
		names = append(names, n)
	}
	return names
}
