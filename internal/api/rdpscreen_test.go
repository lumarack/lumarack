package api

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"encoding/json"
	"io"
	"math/big"
	"net"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/lumarack/lumarack/internal/core/inventory"
	"github.com/lumarack/lumarack/internal/core/org"
	"github.com/lumarack/lumarack/internal/core/rbac"
	"github.com/lumarack/lumarack/internal/core/remotex"
)

// fakeRDP greets, makes the TLS connection, keeps what it receives inside
// and echoes it.
type fakeRDP struct {
	mu   sync.Mutex
	cert tls.Certificate
	got  string
	// plain picks TLS without NLA.
	plain bool
}

func rdpTestCert(t *testing.T, name string) tls.Certificate {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name}, NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: k}
}

func (f *fakeRDP) show(c tls.Certificate) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.cert = c
}

func (f *fakeRDP) received() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.got
}

func (f *fakeRDP) serve(c net.Conn) {
	defer func() { _ = c.Close() }()
	if _, err := io.ReadFull(c, make([]byte, 19)); err != nil {
		return
	}
	f.mu.Lock()
	cert, proto := f.cert, byte(2)
	if f.plain {
		proto = 1
	}
	f.mu.Unlock()
	if _, err := c.Write([]byte{3, 0, 0, 19, 14, 0xd0, 0, 0, 0, 0, 0, 2, 0, 8, 0, proto, 0, 0, 0}); err != nil {
		return
	}
	s := tls.Server(c, &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12})
	b := make([]byte, 4096)
	for {
		n, err := s.Read(b)
		if n > 0 {
			f.mu.Lock()
			f.got += string(b[:n])
			f.mu.Unlock()
			_, _ = s.Write(b[:n])
		}
		if err != nil {
			return
		}
	}
}

type rdpRig struct {
	remoteRig
	server *fakeRDP
}

func newRDPRig(t *testing.T) rdpRig {
	t.Helper()
	r := rdpRig{remoteRig: newRemoteRig(t, rfb), server: &fakeRDP{cert: rdpTestCert(t, "DESK\u202e-1")}}
	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	r.f.ln = ln
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go r.server.serve(c)
		}
	}()
	return r
}

type rdpSeen struct {
	Path, State string
	Seen        rdpCertJSON
	Confirmed   *rdpCertJSON
	NLA         bool
	Code        string
}

func (r rdpRig) check(t *testing.T, cookie string) (int, rdpSeen) {
	t.Helper()
	rec := r.do(t, req{method: http.MethodPost, path: r.route(r.rdp.ID, "rdp-check"), cookie: cookie, body: `{}`})
	var out rdpSeen
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("%d %q: %v", rec.Code, rec.Body, err)
	}
	return rec.Code, out
}

func (r rdpRig) trust(t *testing.T, cookie, fingerprint string) int {
	t.Helper()
	return r.do(t, req{method: http.MethodPost, path: r.route(r.rdp.ID, "rdp-cert"), cookie: cookie, body: `{"fingerprint":"` + fingerprint + `"}`}).Code
}

func (r rdpRig) open(t *testing.T, cookie string, query ...string) *websocket.Conn {
	t.Helper()
	o := r.opts(cookie)
	o.path = r.route(r.rdp.ID, "rdp") + strings.Join(query, "")
	c, status, err := r.dial(t, o)
	if c == nil {
		t.Fatalf("%d %v", status, err)
	}
	return c
}

// viewerHello is the first message of the viewer in the page.
func viewerHello(t *testing.T) string {
	t.Helper()
	b, err := asn1.Marshal(struct {
		Version     int    `asn1:"explicit,tag:0"`
		Destination string `asn1:"explicit,tag:2,utf8"`
		ProxyAuth   string `asn1:"explicit,tag:3,utf8"`
		X224        []byte `asn1:"explicit,tag:6"`
	}{3390, "elsewhere.example:22", "none", []byte{3, 0, 0, 19, 14, 0xe0, 0, 0, 0, 0, 0, 1, 0, 8, 0, 3, 0, 0, 0}})
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestRDPInside(t *testing.T) {
	t.Parallel()
	r := newRDPRig(t)
	const secret = "the login"

	// The server's words are shown without what could disguise them.
	status, seen := r.check(t, r.ops)
	if status != http.StatusOK || seen.State != "new" || !seen.NLA || seen.Path != "direct" || seen.Seen.Name != "DESK-1" ||
		len(seen.Seen.Fingerprint) != 64 || seen.Confirmed != nil {
		t.Fatalf("first look: %d %+v", status, seen)
	}
	refused := func(what, code string) {
		t.Helper()
		c := r.open(t, r.ops)
		wsWrite(t, c, viewerHello(t))
		_ = c.Write(t.Context(), websocket.MessageBinary, []byte(secret)) // The socket may be closed already.
		if _, m := wsRead(t, c); !strings.Contains(m, `"code":"`+code+`"`) {
			t.Errorf("%s: %q", what, m)
		}
		if got := r.server.received(); got != "" {
			t.Errorf("%s: the server received %q", what, got)
		}
	}
	refused("not confirmed", "cert_unconfirmed")

	// Only an admin confirms, and only what was shown.
	if got := r.trust(t, r.ops, seen.Seen.Fingerprint); got != http.StatusForbidden {
		t.Errorf("an operator confirms: %d", got)
	}
	if got := r.trust(t, r.root, strings.Repeat("0", 64)); got != http.StatusConflict {
		t.Errorf("another fingerprint: %d", got)
	}
	if got := r.trust(t, r.root, seen.Seen.Fingerprint); got != http.StatusNoContent {
		t.Fatalf("confirming: %d", got)
	}
	if _, now := r.check(t, r.ops); now.State != "confirmed" || now.Confirmed.ConfirmedAt == nil {
		t.Errorf("after confirming: %+v", now)
	}

	c := r.open(t, r.ops)
	wsWrite(t, c, viewerHello(t))
	if _, m := wsRead(t, c); !strings.Contains(m, `"type":"connected"`) || !strings.Contains(m, `"encrypted":true`) {
		t.Fatalf("first message %q", m)
	}
	if kind, m := wsRead(t, c); kind != websocket.MessageBinary || !strings.Contains(m, string(r.server.cert.Certificate[0])) {
		t.Fatalf("the answer has no certificate: %q", m)
	}
	wsWrite(t, c, secret)
	if _, m := wsRead(t, c); m != secret {
		t.Errorf("echo %q", m)
	}

	// Forgetting the certificate ends the open session.
	if rec := r.do(t, req{method: http.MethodDelete, path: r.route(r.rdp.ID, "rdp-cert"), cookie: r.ops, body: ""}); rec.Code != http.StatusForbidden {
		t.Errorf("an operator forgets: %d", rec.Code)
	}
	if rec := r.do(t, req{method: http.MethodDelete, path: r.route(r.rdp.ID, "rdp-cert"), cookie: r.root, body: ""}); rec.Code != http.StatusNoContent {
		t.Errorf("forgetting: %d", rec.Code)
	}
	if _, m := wsRead(t, c); !strings.Contains(m, "pin_revoked") {
		t.Errorf("not ended: %q", m)
	}
	waitUntil(t, "events", func() bool { return len(r.events(t, remotex.ActionRDP)) == 3 })
	// The refused one never counts as a connection.
	all := r.events(t, remotex.ActionRDP)
	i := slices.IndexFunc(all, func(e eventRow) bool { return e.result == "failure" })
	if i < 0 {
		t.Fatalf("no refusal in the record: %+v", all)
	}
	first := all[i]
	if first.detail(t, "reason") != "cert_unconfirmed" || first.detail(t, "fingerprint") != seen.Seen.Fingerprint {
		t.Errorf("the refusal's event: %+v", first)
	}
}

// A server with another certificate gets nothing of the login (T227).
func TestRDPChangedCertificate(t *testing.T) {
	t.Parallel()
	r := newRDPRig(t)
	_, seen := r.check(t, r.root)
	if got := r.trust(t, r.root, seen.Seen.Fingerprint); got != http.StatusNoContent {
		t.Fatal(got)
	}
	r.server.show(rdpTestCert(t, "DESK-1"))
	c := r.open(t, r.ops)
	wsWrite(t, c, viewerHello(t))
	_ = c.Write(t.Context(), websocket.MessageBinary, []byte("the login"))
	if _, m := wsRead(t, c); !strings.Contains(m, `"code":"cert_changed"`) {
		t.Errorf("answer %q", m)
	}
	if got := r.server.received(); got != "" {
		t.Errorf("the server received %q", got)
	}
	_, now := r.check(t, r.ops)
	if now.State != "changed" || now.Confirmed.Fingerprint != seen.Seen.Fingerprint || now.Seen.Fingerprint == seen.Seen.Fingerprint {
		t.Errorf("shown: %+v", now)
	}

	waitUntil(t, "the record", func() bool { return len(r.events(t, remotex.ActionRDP)) == 1 })
	ev := r.events(t, remotex.ActionRDP)
	if last := ev[len(ev)-1]; last.detail(t, "fingerprint") != now.Seen.Fingerprint || last.detail(t, "confirmed_fingerprint") != seen.Seen.Fingerprint {
		t.Errorf("the record does not name both certificates: %+v", last)
	}

	// Another address is another server: what was confirmed is gone.
	addr := "desk2.test"
	if _, err := r.inv.UpdateEndpoint(t.Context(), "u-root", r.a.ID, r.host.ID, r.rdp.ID, inventory.EndpointUpdate{Address: &addr}); err != nil {
		t.Fatal(err)
	}
	if got := r.trust(t, r.root, now.Seen.Fingerprint); got != http.StatusConflict {
		t.Errorf("confirming what the old address showed: %d", got)
	}
	if _, moved := r.check(t, r.ops); moved.State != "new" {
		t.Errorf("after a move: %+v", moved)
	}
}

func TestRDPRefusals(t *testing.T) {
	t.Parallel()
	r := newRDPRig(t)
	if status, _ := r.check(t, r.ops); status != http.StatusOK {
		t.Fatal(status)
	}
	// The viewer's own words decide nothing: no message, no connection.
	c := r.open(t, r.ops)
	wsWrite(t, c, "GET / HTTP/1.1\r\n\r\n")
	if _, m := wsRead(t, c); !strings.HasPrefix(m, "closed:") && !strings.Contains(m, `"type":"error"`) {
		t.Errorf("answer %q", m)
	}
	waitUntil(t, "the record", func() bool { return len(r.events(t, remotex.ActionRDP)) == 1 })
	if ev := r.events(t, remotex.ActionRDP)[0]; ev.result != "failure" || ev.detail(t, "reason") != "viewer" {
		t.Errorf("event %+v", ev)
	}
	if rec := r.do(t, req{method: http.MethodPost, path: r.route(r.vnc.ID, "rdp-check"), cookie: r.ops, body: `{}`}); rec.Code != http.StatusNotFound {
		t.Errorf("a VNC endpoint: %d", rec.Code)
	}
	if rec := r.do(t, req{method: http.MethodPost, path: r.route(r.vnc.ID, "rdp-cert"), cookie: r.root, body: `{"fingerprint":"` + strings.Repeat("0", 64) + `"}`}); rec.Code != http.StatusNotFound {
		t.Errorf("confirming for a VNC endpoint: %d", rec.Code)
	}
	// Only through the endpoint's own workspace.
	_, seen := r.check(t, r.ops)
	foreign := strings.Replace(r.route(r.rdp.ID, "rdp-cert"), r.a.ID, r.b.ID, 1)
	for _, m := range []string{http.MethodPost, http.MethodDelete} {
		if rec := r.do(t, req{method: m, path: foreign, cookie: r.root, body: `{"fingerprint":"` + seen.Seen.Fingerprint + `"}`}); rec.Code == http.StatusNoContent {
			t.Errorf("%s through another workspace: %d", m, rec.Code)
		}
	}
	if _, now := r.check(t, r.ops); now.State != "new" {
		t.Errorf("confirmed through another workspace: %+v", now)
	}

	closed := func(what, code string) {
		t.Helper()
		if _, got := r.check(t, r.ops); got.Code != code {
			t.Errorf("%s, check: %+v", what, got)
		}
		c := r.open(t, r.ops)
		if _, m := wsRead(t, c); !strings.Contains(m, `"code":"`+code+`"`) {
			t.Errorf("%s, screen: %q", what, m)
		}
	}
	if err := r.inv.SetHostSettings(t.Context(), "u-root", r.a.ID, r.host.ID, org.Settings{Environment: new("prod")}); err != nil {
		t.Fatal(err)
	}
	closed("prod unconfirmed", "prod_unconfirmed")
	if err := r.inv.SetHostSettings(t.Context(), "u-root", r.a.ID, r.host.ID, org.Settings{Environment: new("lab")}); err != nil {
		t.Fatal(err)
	}
	r.seal.mu.Lock()
	r.seal.sealed = true
	r.seal.mu.Unlock()
	closed("sealed", "sealed")
	r.seal.mu.Lock()
	r.seal.sealed = false
	r.seal.mu.Unlock()

	if err := r.rbac.SetMembership(context.Background(), "u-root", "u-ops", r.a.ID, rbac.RoleViewer); err != nil {
		t.Fatal(err)
	}
	if status := r.do(t, req{method: http.MethodPost, path: r.route(r.rdp.ID, "rdp-check"), cookie: r.ops, body: `{}`}).Code; status != http.StatusForbidden {
		t.Errorf("a viewer: %d", status)
	}
}

// A certificate that replaces the confirmed one ends what was opened with
// the old one, and a server without NLA is named before a login is typed.
func TestRDPReplacedCertificate(t *testing.T) {
	t.Parallel()
	r := newRDPRig(t)
	r.server.mu.Lock()
	r.server.plain = true
	r.server.mu.Unlock()
	_, seen := r.check(t, r.root)
	if seen.NLA {
		t.Error("a server without NLA is not named")
	}
	r.trust(t, r.root, seen.Seen.Fingerprint)
	// The page must say that it told the user.
	c := r.open(t, r.ops)
	wsWrite(t, c, viewerHello(t))
	if _, m := wsRead(t, c); !strings.Contains(m, `"code":"rdp_plain"`) || r.server.received() != "" {
		t.Errorf("a login without NLA that nobody was told of: %q", m)
	}
	c = r.open(t, r.ops, "?plain=ok")
	wsWrite(t, c, viewerHello(t))
	wsRead(t, c)
	wsRead(t, c)
	r.server.show(rdpTestCert(t, "DESK-1"))
	_, now := r.check(t, r.root)
	if got := r.trust(t, r.root, now.Seen.Fingerprint); got != http.StatusNoContent {
		t.Fatal(got)
	}
	if _, m := wsRead(t, c); !strings.Contains(m, "pin_revoked") {
		t.Errorf("not ended: %q", m)
	}
}

func TestRDPWeakKey(t *testing.T) {
	t.Parallel()
	r := newRDPRig(t)
	k, err := rsa.GenerateKey(rand.Reader, 1024) // #nosec G403 -- the weak key under test
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	r.server.show(tls.Certificate{Certificate: [][]byte{der}, PrivateKey: k})
	if status, got := r.check(t, r.root); status != http.StatusConflict || got.Code != "cert_key" {
		t.Errorf("%d %+v", status, got)
	}
	sum := sha256.Sum256(der)
	ev := r.events(t, remotex.ActionRDPCertRead)
	if len(ev) != 1 || ev[0].result != "failure" || ev[0].detail(t, "fingerprint") != strings.ToUpper(hex.EncodeToString(sum[:])) {
		t.Errorf("events %+v", ev)
	}
}

func (e eventRow) detail(t *testing.T, name string) any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal([]byte(e.details), &m); err != nil {
		t.Fatal(err)
	}
	return m[name]
}
