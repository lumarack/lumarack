package rdpgate

import (
	"bytes"
	"encoding/asn1"
	"errors"
	"io"
	"strings"
	"testing"
)

func request(t *testing.T, change func(*pdu)) []byte {
	t.Helper()
	p := pdu{Version: version, Destination: "server", ProxyAuth: "x",
		X224: []byte{3, 0, 0, 19, 14, 0xe0, 0, 0, 0, 0, 0, 1, 0, 8, 0, 0x0b, 0, 0, 0}}
	change(&p)
	b, err := asn1.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestParseRequest(t *testing.T) {
	t.Parallel()
	got, err := ParseRequest(request(t, func(*pdu) {}))
	if err != nil || got != All {
		t.Fatalf("%v %v", got, err)
	}
	cookie := []byte("Cookie: mstshash=a\r\n")
	got, err = ParseRequest(request(t, func(p *pdu) {
		n := len(cookie) + 19
		p.X224 = append(append([]byte{3, 0, 0, byte(n), byte(n - 5), 0xe0, 0, 0, 0, 0, 0}, cookie...), 1, 0, 8, 0, 2, 0, 0, 0) // #nosec G115 -- small
	}))
	if err != nil || got != protoHybrid {
		t.Errorf("with a cookie: %v %v", got, err)
	}
	bad := map[string]func(*pdu){
		"version":         func(p *pdu) { p.Version = 1 },
		"no greeting":     func(p *pdu) { p.X224 = nil },
		"wrong length":    func(p *pdu) { p.X224[3] = 20 },
		"other message":   func(p *pdu) { p.X224[5] = 0xf0 },
		"no negotiation":  func(p *pdu) { p.X224[11] = 9 },
		"no TLS":          func(p *pdu) { p.X224[15] = 0 },
		"unknown only":    func(p *pdu) { p.X224[15] = 4 },
		"a certificate":   func(p *pdu) { p.Chain = [][]byte{{1}} },
		"more than bound": func(p *pdu) { p.ProxyAuth = strings.Repeat("a", maxRequest) },
	}
	for name, change := range bad {
		if _, err := ParseRequest(request(t, change)); !errors.Is(err, ErrRequest) {
			t.Errorf("%s: %v", name, err)
		}
	}
	for _, b := range [][]byte{nil, {0x30}, []byte("GET / HTTP/1.1\r\n"), append(request(t, func(*pdu) {}), 0)} {
		if _, err := ParseRequest(b); !errors.Is(err, ErrRequest) {
			t.Errorf("%q: %v", b, err)
		}
	}
}

type pipe struct {
	io.Reader
	sent bytes.Buffer
}

func (p *pipe) Write(b []byte) (int, error) { return p.sent.Write(b) }

func TestGreet(t *testing.T) {
	t.Parallel()
	answer := func(kind, proto byte) []byte {
		return []byte{3, 0, 0, 19, 14, 0xd0, 0, 0, 0, 0, 0, kind, 0, 8, 0, proto, 0, 0, 0}
	}
	cases := []struct {
		name   string
		answer []byte
		want   Protocols
		err    error
	}{
		{"NLA", answer(2, 2), All, nil},
		{"TLS only", answer(2, 1), All, nil},
		{"not asked for", answer(2, 1), protoHybrid, ErrNoTLS},
		{"RDP's own encryption", answer(2, 0), All, ErrNoTLS},
		{"two at once", answer(2, 3), All, ErrNoTLS},
		{"refusal", answer(3, 2), All, ErrNoTLS},
		{"old server", []byte{3, 0, 0, 11, 6, 0xd0, 0, 0, 0, 0, 0}, All, ErrNoTLS},
		{"SMTP", []byte("220 mail.example ESMTP\r\n"), All, ErrNotRDP},
		{"another message", append([]byte{3, 0, 0, 19, 14, 0x80}, make([]byte, 13)...), All, ErrNotRDP},
		{"huge", []byte{3, 0, 0xff, 0xff}, All, ErrNotRDP},
		{"cut", answer(2, 2)[:12], All, ErrNotRDP},
		{"silent", nil, All, ErrNotRDP},
	}
	for _, c := range cases {
		p := &pipe{Reader: bytes.NewReader(c.answer)}
		got, err := Greet(p, c.want)
		if !errors.Is(err, c.err) || err == nil && !bytes.Equal(got, c.answer) || err != nil && got != nil {
			t.Errorf("%s: %x %v", c.name, got, err)
		}
		if NLA(got) != (c.name == "NLA") {
			t.Errorf("%s: NLA %t", c.name, NLA(got))
		}
		if want := []byte{3, 0, 0, 19, 14, 0xe0, 0, 0, 0, 0, 0, 1, 0, 8, 0, byte(c.want), 0, 0, 0}; !bytes.Equal(p.sent.Bytes(), want) { // #nosec G115 -- small
			t.Errorf("%s: sent %x", c.name, p.sent.Bytes())
		}
	}
}
