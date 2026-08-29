package server

import (
	"bufio"
	"errors"
	"strings"

	"github.com/hed0rah/ja4-loko/internal/ja4"
)

const maxHeaders = 256

var errTooManyHeaders = errors.New("server: too many request headers")

// readRequest reads a single HTTP/1.x request head (request line + headers) from
// br, preserving header wire order and original casing so JA4H_b is accurate.
// It does not read a body; this server only needs the head. The request target
// is returned separately for routing.
func readRequest(br *bufio.Reader) (req *ja4.HTTPRequest, target string, err error) {
	line, err := readLine(br)
	if err != nil {
		return nil, "", err
	}
	method, rest, ok := strings.Cut(line, " ")
	if !ok {
		return nil, "", errors.New("malformed request line")
	}
	target, proto, ok := strings.Cut(rest, " ")
	if !ok {
		return nil, "", errors.New("malformed request line")
	}
	version := strings.TrimPrefix(proto, "HTTP/")

	req = &ja4.HTTPRequest{Method: method, Version: version}
	for {
		if len(req.Headers) >= maxHeaders {
			return nil, "", errTooManyHeaders
		}
		hl, err := readLine(br)
		if err != nil {
			return nil, "", err
		}
		if hl == "" {
			break // end of headers
		}
		name, value, ok := strings.Cut(hl, ":")
		if !ok {
			continue
		}
		req.Headers = append(req.Headers, ja4.Header{
			Name:  strings.TrimSpace(name),
			Value: strings.TrimSpace(value),
		})
	}
	return req, target, nil
}

// readLine reads a single CRLF-terminated line and returns it without the CRLF.
func readLine(br *bufio.Reader) (string, error) {
	line, err := br.ReadString('\n')
	if err != nil {
		return "", err
	}
	return strings.TrimRight(line, "\r\n"), nil
}
