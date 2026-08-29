package server

import (
	"strings"
	"testing"

	"github.com/hed0rah/ja4-loko/internal/ja4"
)

func TestInjectFooterPlacement(t *testing.T) {
	res := Result{JA4: "t13d1516h2_8daaf6152771_806a8c22fdea", JA4H: "ge11nn030000_a_b"}

	// with </body>: the visible strip goes just before it
	out := string(injectFooter([]byte("<html><body>hi</body></html>"), res))
	if !strings.Contains(out, res.JA4) {
		t.Fatalf("footer missing JA4: %s", out)
	}
	if strings.Index(out, "ja4-loko &middot;") > strings.Index(out, "</body>") {
		t.Fatalf("footer not spliced before </body>: %s", out)
	}

	// without </body>: appended, original preserved
	out2 := string(injectFooter([]byte("plain"), res))
	if !strings.HasPrefix(out2, "plain") || !strings.Contains(out2, res.JA4) {
		t.Fatalf("append case wrong: %s", out2)
	}
}

func TestContentLength(t *testing.T) {
	req := &ja4.HTTPRequest{Headers: []ja4.Header{{Name: "Content-Length", Value: "42"}}}
	if got := contentLength(req); got != 42 {
		t.Fatalf("contentLength = %d, want 42", got)
	}
	if got := contentLength(&ja4.HTTPRequest{}); got != 0 {
		t.Fatalf("contentLength(empty) = %d, want 0", got)
	}
}
