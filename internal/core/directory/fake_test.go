package directory

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	ber "github.com/go-asn1-ber/asn1-ber"
	"github.com/go-ldap/ldap/v3"
)

// fakeDir is a small LDAP server: simple binds, and searches with the
// filters this package sends. Trials against OpenLDAP and Samba are in the
// brief; this one also misbehaves on request.
type fakeDir struct {
	t    *testing.T
	addr string
	ca   string // PEM
	cert tls.Certificate

	mu      sync.Mutex
	entries map[string]map[string][]string // by lower-case DN
	pass    map[string]string              // by lower-case bind name
	binds   []string
	filters []string
	// plain: the first bytes are not TLS; startTLS is refused when noTLS.
	noTLS bool
	// answer replaces the reply to a search with raw bytes.
	answer func(id int64) []byte
	// refs are sent as continuation references with every search.
	refs []string
	// hide leaves attributes out of answers.
	hide map[string]bool
	// code, when set, ends every search; cut breaks the connection at a
	// search whose filter contains it.
	code int64
	cut  string
	// open is how many connections were made.
	open int
}

type certOption func(*x509.Certificate)

func newCert(t testing.TB, opts ...certOption) (tls.Certificate, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	c := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "dir"}, NotBefore: time.Now().Add(-time.Hour),
		NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		DNSNames: []string{"dir.test"}, IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}}
	for _, o := range opts {
		o(c)
	}
	der, err := x509.CreateCertificate(rand.Reader, c, c, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key},
		string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

func newFake(t *testing.T, direct bool, opts ...certOption) *fakeDir {
	t.Helper()
	limitBER()
	f := &fakeDir{t: t, entries: map[string]map[string][]string{}, pass: map[string]string{}, hide: map[string]bool{}}
	f.cert, f.ca = newCert(t, opts...)
	l, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	f.addr = l.Addr().String()
	var wg sync.WaitGroup
	conns := map[net.Conn]bool{}
	t.Cleanup(func() {
		_ = l.Close()
		f.mu.Lock()
		for c := range conns {
			_ = c.Close()
		}
		f.mu.Unlock()
		wg.Wait()
	})
	wg.Go(func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			f.mu.Lock()
			f.open++
			conns[c] = true
			f.mu.Unlock()
			wg.Go(func() {
				defer func() { _ = c.Close() }()
				if direct {
					f.serve(tls.Server(c, f.tls()), true)
				} else {
					f.serve(c, false)
				}
			})
		}
	})
	return f
}

func (f *fakeDir) tls() *tls.Config {
	return &tls.Config{Certificates: []tls.Certificate{f.cert}, MinVersion: tls.VersionTLS12}
}

func (f *fakeDir) add(dn string, attrs map[string][]string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.entries[strings.ToLower(dn)] = attrs
	attrs["\x00dn"] = []string{dn}
}

func (f *fakeDir) set(dn, attr string, values ...string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.entries[strings.ToLower(dn)][attr] = values
}

func (f *fakeDir) remove(dn string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.entries, strings.ToLower(dn))
}

// bindsAs counts the binds with name.
func (f *fakeDir) bindsAs(name string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := 0
	for _, b := range f.binds {
		if strings.EqualFold(b, name) {
			n++
		}
	}
	return n
}

func result(id int64, tag ber.Tag, code int64) *ber.Packet {
	p := envelope(id)
	r := ber.Encode(ber.ClassApplication, ber.TypeConstructed, tag, nil, "")
	r.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagEnumerated, code, ""))
	r.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "", ""))
	r.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "the server's own words", ""))
	p.AppendChild(r)
	return p
}

func envelope(id int64) *ber.Packet {
	p := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSequence, nil, "")
	p.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagInteger, id, ""))
	return p
}

func (f *fakeDir) serve(c net.Conn, secure bool) {
	bound := ""
	for {
		req, err := ber.ReadPacket(c)
		if err != nil || len(req.Children) < 2 {
			return
		}
		id, _ := req.Children[0].Value.(int64)
		op := req.Children[1]
		switch op.Tag {
		case ldap.ApplicationBindRequest:
			name, _ := op.Children[1].Value.(string)
			password := op.Children[2].Data.String()
			f.mu.Lock()
			f.binds = append(f.binds, name)
			want, ok := f.pass[strings.ToLower(name)]
			f.mu.Unlock()
			code := int64(ldap.LDAPResultInvalidCredentials)
			// An empty password succeeds, as on many real servers.
			if secure && (password == "" || ok && password == want) {
				code, bound = 0, name
			}
			_, _ = c.Write(result(id, ldap.ApplicationBindResponse, code).Bytes())
		case ldap.ApplicationExtendedRequest:
			if f.noTLS {
				_, _ = c.Write(result(id, ldap.ApplicationExtendedResponse, ldap.LDAPResultUnavailable).Bytes())
				continue
			}
			_, _ = c.Write(result(id, ldap.ApplicationExtendedResponse, 0).Bytes())
			t := tls.Server(c, f.tls())
			if t.HandshakeContext(f.t.Context()) != nil {
				return
			}
			c, secure = t, true
		case ldap.ApplicationSearchRequest:
			f.search(c, id, op, bound != "")
		default:
			return
		}
	}
}

func (f *fakeDir) search(c net.Conn, id int64, op *ber.Packet, bound bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.answer != nil {
		_, _ = c.Write(f.answer(id))
		_ = c.Close()
		return
	}
	done := func(code int64) { _, _ = c.Write(result(id, ldap.ApplicationSearchResultDone, code).Bytes()) }
	if !bound {
		done(ldap.LDAPResultInsufficientAccessRights)
		return
	}
	base, _ := op.Children[0].Value.(string)
	base = strings.ToLower(base)
	scope, _ := op.Children[1].Value.(int64)
	limit, _ := op.Children[3].Value.(int64)
	text, _ := ldap.DecompileFilter(op.Children[6])
	f.filters = append(f.filters, text)
	if f.cut != "" && strings.Contains(text, f.cut) {
		_ = c.Close()
		return
	}
	if f.code != 0 {
		done(f.code)
		return
	}
	if _, ok := f.entries[base]; !ok {
		done(ldap.LDAPResultNoSuchObject)
		return
	}
	for _, r := range f.refs {
		p := envelope(id)
		ref := ber.Encode(ber.ClassApplication, ber.TypeConstructed, 19, nil, "")
		ref.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, r, ""))
		p.AppendChild(ref)
		_, _ = c.Write(p.Bytes())
	}
	n := int64(0)
	for dn, attrs := range f.entries {
		if scope == ldap.ScopeBaseObject && dn != base || dn != base && !strings.HasSuffix(dn, ","+base) || !match(attrs, op.Children[6]) {
			continue
		}
		if n++; n > limit {
			done(ldap.LDAPResultSizeLimitExceeded)
			return
		}
		p := envelope(id)
		e := ber.Encode(ber.ClassApplication, ber.TypeConstructed, ldap.ApplicationSearchResultEntry, nil, "")
		e.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, attrs["\x00dn"][0], ""))
		list := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSequence, nil, "")
		for _, want := range op.Children[7].Children {
			name, _ := want.Value.(string)
			values := attrs[name]
			if len(values) == 0 || f.hide[name] {
				continue
			}
			a := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSequence, nil, "")
			a.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, name, ""))
			set := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSet, nil, "")
			for _, v := range values {
				set.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, v, ""))
			}
			a.AppendChild(set)
			list.AppendChild(a)
		}
		e.AppendChild(list)
		p.AppendChild(e)
		_, _ = c.Write(p.Bytes())
	}
	done(0)
}

func match(attrs map[string][]string, p *ber.Packet) bool {
	text := func(p *ber.Packet) string { return string(bytes.Clone(p.Data.Bytes())) }
	switch p.Tag {
	case ldap.FilterAnd:
		for _, c := range p.Children {
			if !match(attrs, c) {
				return false
			}
		}
		return true
	case ldap.FilterOr:
		for _, c := range p.Children {
			if match(attrs, c) {
				return true
			}
		}
	case ldap.FilterNot:
		return !match(attrs, p.Children[0])
	case ldap.FilterPresent:
		name := text(p)
		return strings.EqualFold(name, "objectClass") || len(attrs[name]) > 0
	case ldap.FilterEqualityMatch:
		name, want := text(p.Children[0]), text(p.Children[1])
		for _, v := range attrs[name] {
			if strings.EqualFold(v, want) {
				return true
			}
		}
	case ldap.FilterSubstrings:
		for _, v := range attrs[text(p.Children[0])] {
			if strings.Contains(strings.ToLower(v), strings.ToLower(text(p.Children[1].Children[0]))) {
				return true
			}
		}
	}
	return false
}
