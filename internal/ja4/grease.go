package ja4

// GREASE (Generate Random Extensions And Sustain Extensibility, RFC 8701) values
// are injected by clients (notably Chrome) into cipher lists, extension lists,
// supported groups, etc. to keep middleboxes tolerant of unknown values. They are
// random per-connection, so every JA4+ calculation must strip them or the hash
// becomes non-deterministic. The 16 reserved values are 0x0a0a, 0x1a1a, ... 0xfafa:
// both bytes equal, low nibble of each == 0xa.
func isGREASE(v uint16) bool {
	hi := byte(v >> 8)
	lo := byte(v)
	return hi == lo && (lo&0x0f) == 0x0a
}
