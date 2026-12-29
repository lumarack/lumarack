package proxy

import (
	"bytes"
	"net/http"
	"net/textproto"
	"strings"
	"testing"
)

// TestTokenSpelling: a card gets the token's header as its page wrote it, not
// as Go spells it, on the wire.
func TestTokenSpelling(t *testing.T) {
	t.Parallel()
	for _, name := range []string{"CSRF_TOKEN", "CSRF-TOKEN"} {
		in := http.Header{textproto.CanonicalMIMEHeaderKey(name): {"abc"}, "X-Requested-With": {"XMLHttpRequest"}}
		h, ok := upHeader(in, "https://panel.example", "https://198.51.100.20")
		if !ok {
			t.Fatal("refused")
		}
		r, err := http.NewRequestWithContext(t.Context(), http.MethodPost, "https://198.51.100.20/cgi/xml_dispatcher.cgi", strings.NewReader("op=x"))
		if err != nil {
			t.Fatal(err)
		}
		r.Header = h
		var wire bytes.Buffer
		if err := r.Write(&wire); err != nil {
			t.Fatal(err)
		}
		if n := strings.Count(strings.ToLower(wire.String()), "csrf"); !strings.Contains(wire.String(), "\r\n"+name+": abc\r\n") || n != 1 {
			t.Errorf("%s: %d in %q", name, n, wire.String())
		}
	}
}
