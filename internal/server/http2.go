package server

import (
	"bytes"
	"errors"
	"io"

	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"

	"github.com/hed0rah/ja4-loko/internal/ja4"
)

// h2Conn is a minimal HTTP/2 exchange over an already-established (ALPN-negotiated)
// TLS connection: enough to read one request's HEADERS with wire-order fidelity and
// send one response. It exists because net/http's h2 server hides header order,
// which JA4H_b depends on, the same reason the h1 path is hand-rolled.
type h2Conn struct {
	fr       *http2.Framer
	enc      *hpack.Encoder
	encBuf   *bytes.Buffer
	streamID uint32
}

// readRequestH2 reads the client preface and frames until the request HEADERS frame,
// HPACK-decoding it into an ordered HTTPRequest (pseudo-headers included; JA4H
// excludes them). It returns an h2Conn positioned to send the response.
func readRequestH2(rw io.ReadWriter) (*ja4.HTTPRequest, string, *h2Conn, error) {
	pf := make([]byte, len(http2.ClientPreface))
	if _, err := io.ReadFull(rw, pf); err != nil {
		return nil, "", nil, err
	}
	if string(pf) != http2.ClientPreface {
		return nil, "", nil, errors.New("bad HTTP/2 client preface")
	}

	c := &h2Conn{fr: http2.NewFramer(rw, rw), encBuf: &bytes.Buffer{}}
	c.enc = hpack.NewEncoder(c.encBuf)
	if err := c.fr.WriteSettings(); err != nil {
		return nil, "", nil, err
	}

	dec := hpack.NewDecoder(4096, nil)
	for frames := 0; ; frames++ {
		if frames > 128 {
			return nil, "", nil, errors.New("too many HTTP/2 frames before HEADERS")
		}
		f, err := c.fr.ReadFrame()
		if err != nil {
			return nil, "", nil, err
		}
		switch f := f.(type) {
		case *http2.SettingsFrame:
			if !f.IsAck() {
				_ = c.fr.WriteSettingsAck()
			}
		case *http2.HeadersFrame:
			// reads only this HEADERS frame's block; headers split across CONTINUATION
			// frames (rare: very large cookies) are not reassembled, a known limit.
			// A proper fix must cap total header bytes to avoid a CONTINUATION-flood DoS.
			fields, err := dec.DecodeFull(f.HeaderBlockFragment())
			if err != nil {
				return nil, "", nil, err
			}
			req := &ja4.HTTPRequest{Version: "2"}
			target := "/"
			for _, hf := range fields {
				switch hf.Name {
				case ":method":
					req.Method = hf.Value
				case ":path":
					target = hf.Value
				}
				req.Headers = append(req.Headers, ja4.Header{Name: hf.Name, Value: hf.Value})
			}
			c.streamID = f.StreamID
			return req, target, c, nil
		}
	}
}

// respond sends a single HTTP/2 response (HEADERS + DATA, END_STREAM).
func (c *h2Conn) respond(status string, ctype string, body []byte) error {
	c.encBuf.Reset()
	_ = c.enc.WriteField(hpack.HeaderField{Name: ":status", Value: status})
	_ = c.enc.WriteField(hpack.HeaderField{Name: "content-type", Value: ctype})
	if err := c.fr.WriteHeaders(http2.HeadersFrameParam{
		StreamID:      c.streamID,
		BlockFragment: c.encBuf.Bytes(),
		EndHeaders:    true,
		EndStream:     len(body) == 0,
	}); err != nil {
		return err
	}
	if len(body) > 0 {
		if err := c.fr.WriteData(c.streamID, true, body); err != nil {
			return err
		}
	}
	// tell the client we are done so it doesn't wait for more streams
	return c.fr.WriteGoAway(c.streamID, http2.ErrCodeNo, nil)
}
