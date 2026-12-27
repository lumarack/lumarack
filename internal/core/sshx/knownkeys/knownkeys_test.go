package knownkeys

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/binary"
	"errors"
	"fmt"
	"math/big"
	"slices"
	"strings"
	"testing"
	"unicode/utf16"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
)

type testKeys struct{ ed, ec, rsa ssh.PublicKey }

func newKeys(t testing.TB) testKeys {
	t.Helper()
	pub := func(k any, err error) ssh.PublicKey {
		if err != nil {
			t.Fatal(err)
		}
		p, err := ssh.NewPublicKey(k)
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	ed, _, err := ed25519.GenerateKey(rand.Reader)
	edp := pub(ed, err)
	ec, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	r, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	return testKeys{ed: edp, ec: pub(&ec.PublicKey, nil), rsa: pub(&r.PublicKey, nil)}
}

// putty writes a key as PuTTY does: the numbers of its public half.
func putty(t testing.TB, k ssh.PublicKey) (typ, value string) {
	t.Helper()
	switch c := k.(ssh.CryptoPublicKey).CryptoPublicKey().(type) {
	case ed25519.PublicKey:
		x, y := decompress(t, c)
		return "ssh-ed25519", fmt.Sprintf("0x%x,0x%x", x, y)
	case *ecdsa.PublicKey:
		b, err := c.Bytes()
		if err != nil {
			t.Fatal(err)
		}
		n := (len(b) - 1) / 2
		return "ecdsa-sha2-nistp256", fmt.Sprintf("nistp256,0x%x,0x%x", new(big.Int).SetBytes(b[1:1+n]), new(big.Int).SetBytes(b[1+n:]))
	case *rsa.PublicKey:
		return "rsa2", fmt.Sprintf("0x%x,0x%x", c.E, c.N)
	}
	t.Fatal("key type")
	return "", ""
}

// decompress finds the point of an Ed25519 key (RFC 8032, 5.1.3).
func decompress(t testing.TB, k ed25519.PublicKey) (x, y *big.Int) {
	t.Helper()
	p := new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 255), big.NewInt(19))
	b := bytes.Clone(k)
	sign := uint(b[31] >> 7)
	b[31] &= 0x7f
	slices.Reverse(b)
	y = new(big.Int).SetBytes(b)
	d := new(big.Int).ModInverse(big.NewInt(121666), p)
	d.Mul(d, big.NewInt(-121665)).Mod(d, p)
	yy := new(big.Int).Mul(y, y)
	num := new(big.Int).Sub(yy, big.NewInt(1))
	den := new(big.Int).Mul(d, yy)
	den.Add(den, big.NewInt(1)).ModInverse(den.Mod(den, p), p)
	x = new(big.Int).ModSqrt(num.Mul(num, den).Mod(num, p), p)
	if x == nil {
		t.Fatal("no point")
	}
	if x.Bit(0) != sign {
		x.Sub(p, x)
	}
	return x, y
}

func find(t *testing.T, f *File, host string, port int) Found {
	t.Helper()
	out, err := f.Find(t.Context(), []Place{{Host: "192.0.2.99", Port: 22}, {Host: host, Port: port}})
	if err != nil || len(out[0].Keys) != 0 {
		t.Fatalf("%v, %v", out, err)
	}
	return out[1]
}

func same(got []ssh.PublicKey, want ...ssh.PublicKey) bool {
	return slices.EqualFunc(got, want, func(a, b ssh.PublicKey) bool { return bytes.Equal(a.Marshal(), b.Marshal()) })
}

func TestKnownHosts(t *testing.T) {
	t.Parallel()
	k := newKeys(t)
	line := func(key ssh.PublicKey, names ...string) string { return knownhosts.Line(names, key) }
	hashed := func(key ssh.PublicKey, addr string) string {
		return knownhosts.HashHostname(knownhosts.Normalize(addr)) + " " + strings.TrimSpace(string(ssh.MarshalAuthorizedKey(key)))
	}
	file := strings.Join([]string{
		"# a comment", "",
		line(k.ed, "Web-01.example.test:22", "192.0.2.10:22") + " me@laptop",
		line(k.rsa, "192.0.2.10:22"),
		line(k.ec, "192.0.2.10:2222"),
		hashed(k.ed, "192.0.2.20:22"), hashed(k.ec, "192.0.2.20:2222"),
		"@cert-authority *.example.test " + strings.TrimSpace(string(ssh.MarshalAuthorizedKey(k.ed))),
		"*.example.test " + strings.TrimSpace(string(ssh.MarshalAuthorizedKey(k.ed))),
		"!a,b " + strings.TrimSpace(string(ssh.MarshalAuthorizedKey(k.ed))),
		"192.0.2.30 ssh-rsa " + strings.Fields(string(ssh.MarshalAuthorizedKey(k.ed)))[1],
		"192.0.2.31 ssh-ed25519 AAAA", "nonsense",
		"@revoked 192.0.2.4? " + strings.TrimSpace(string(ssh.MarshalAuthorizedKey(k.ec))),
	}, "\r\n")
	f, err := Read([]byte(file))
	if err != nil || f.Format != FormatKnownHosts || f.Len() != 6 || f.Skipped != 6 {
		t.Fatalf("%+v, %v", f, err)
	}
	for _, c := range []struct {
		host string
		port int
		want []ssh.PublicKey
	}{
		{"192.0.2.10", 22, []ssh.PublicKey{k.ed, k.rsa}}, {"WEB-01.example.test", 22, []ssh.PublicKey{k.ed}},
		{"192.0.2.10", 2222, []ssh.PublicKey{k.ec}}, {"192.0.2.20", 22, []ssh.PublicKey{k.ed}},
		{"192.0.2.20", 2222, []ssh.PublicKey{k.ec}}, {"192.0.2.1", 22, nil}, {"db.example.test", 22, nil}, {"192.0.2.30", 22, nil},
	} {
		if got := find(t, f, c.host, c.port); !same(got.Keys, c.want...) || slices.ContainsFunc(c.want, func(w ssh.PublicKey) bool { return w == k.ec }) != same(got.Revoked, k.ec) {
			t.Errorf("%s:%d: %d keys, want %d", c.host, c.port, len(got.Keys), len(c.want))
		}
	}
}

func TestPuTTYAndMobaXterm(t *testing.T) {
	t.Parallel()
	k := newKeys(t)
	var reg, moba strings.Builder
	reg.WriteString("Windows Registry Editor Version 5.00\r\n\r\n[HKEY_CURRENT_USER\\Software\\SimonTatham\\PuTTY\\Sessions\\x]\r\n\"HostName\"=\"192.0.2.10\"\r\n\r\n" +
		"[HKEY_CURRENT_USER\\Software\\SimonTatham\\PuTTY\\SshHostKeys]\r\n")
	moba.WriteString("[Bookmarks]\r\nSubRep=\r\nweb=#109#0%192.0.2.10\r\n[SSH_Hostkeys]\r\n")
	for i, key := range []ssh.PublicKey{k.ed, k.ec, k.rsa} {
		typ, v := putty(t, key)
		for _, at := range []string{"22:192.0.2.10", fmt.Sprintf("%d:web%%2D01.example.test", 2200+i)} {
			fmt.Fprintf(&reg, "\"%s@%s\"=\"%s\"\r\n", typ, at, v)
			fmt.Fprintf(&moba, "%s@%s=%s\r\n", typ, at, v)
		}
	}
	_, v := putty(t, k.ed)
	x, y, _ := strings.Cut(v, ",")
	bad := []string{
		"ssh-ed25519@22:192.0.2.11=" + y + "," + x, "ssh-ed25519@22:192.0.2.11=" + x + "1," + y, "ssh-ed25519@0:192.0.2.11=" + v,
		"ecdsa-sha2-nistp256@22:192.0.2.11=nistp256,0x1,0x2", "ecdsa-sha2-nistp256@22:192.0.2.11=nistp384,0x1,0x2",
		"rsa2@22:192.0.2.11=0x10001", "rsa2@22:192.0.2.11=0x10001,0x4", "dss@22:192.0.2.11=0x1,0x2", "ssh-ed25519@22:a%0ab=" + v,
	}
	for _, b := range bad {
		n, v, _ := strings.Cut(b, "=")
		fmt.Fprintf(&reg, "\"%s\"=\"%s\"\r\n", n, v)
		moba.WriteString(b + "\r\n")
	}
	moba.WriteString("[Other]\r\nssh-ed25519@22:192.0.2.12=" + v + "\r\n")
	wide := []byte{0xff, 0xfe}
	for _, u := range utf16.Encode([]rune(reg.String())) {
		wide = binary.LittleEndian.AppendUint16(wide, u)
	}
	for name, data := range map[string][]byte{FormatPuTTY: wide, "ascii": []byte(reg.String()), FormatMobaXterm: []byte(moba.String())} {
		f, err := Read(data)
		if err != nil || f.Len() != 6 || f.Skipped != len(bad) || f.Format != FormatMobaXterm && f.Format != FormatPuTTY {
			t.Fatalf("%s: %+v, %v", name, f, err)
		}
		if got := find(t, f, "192.0.2.10", 22); !same(got.Keys, k.ed, k.ec, k.rsa) {
			t.Errorf("%s: %d keys", name, len(got.Keys))
		}
		if got := find(t, f, "web-01.example.test", 2201); !same(got.Keys, k.ec) {
			t.Errorf("%s: other port: %d keys", name, len(got.Keys))
		}
		for _, none := range []string{"192.0.2.11", "192.0.2.12"} {
			if got := find(t, f, none, 22); len(got.Keys) != 0 {
				t.Errorf("%s: %s has keys", name, none)
			}
		}
	}
}

func TestRefused(t *testing.T) {
	t.Parallel()
	for name, data := range map[string][]byte{"empty": nil, "binary": {0, 1, 2}, "odd": {0xff, 0xfe, 0x41}, "text": []byte("hello\nworld")} {
		if _, err := Read(data); !errors.Is(err, ErrFormat) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := Read(make([]byte, MaxFileBytes+1)); !errors.Is(err, ErrTooLarge) {
		t.Error(err)
	}
}

// A file cannot ask for more memory or time than the bounds allow, and stops
// with the request.
func TestWorkBound(t *testing.T) {
	t.Parallel()
	k := newKeys(t)
	key := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(k.ed)))
	places := make([]Place, 1000)
	for i := range places {
		places[i] = Place{Host: fmt.Sprintf("10.0.%d.%d", i/250, i%250), Port: 22}
	}
	f, err := Read([]byte(strings.Repeat("@revoked "+strings.TrimSuffix(strings.Repeat("*,", 100), ",")+" "+key+"\n", 5000) + "10.0.0.1 " + key))
	if err != nil {
		t.Fatal(err)
	}
	if out, err := f.Find(t.Context(), places); err != nil || !same(out[1].Revoked, k.ed) || len(out[2].Revoked) != 0 {
		t.Fatalf("revoked everywhere: %v", err)
	}
	same := make([]Place, 5000)
	for i := range same {
		same[i] = Place{Host: "10.0.0.1", Port: 22}
	}
	if f, err = Read([]byte(strings.Repeat("10.0.0.1 "+key+"\n", 15000))); err != nil {
		t.Fatal(err)
	}
	if _, err := f.Find(t.Context(), same); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("work: %v", err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := f.Find(ctx, places); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled: %v", err)
	}
}

func FuzzRead(f *testing.F) {
	k := newKeys(f)
	line := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(k.ed)))
	f.Add([]byte("192.0.2.1 " + line))
	f.Add([]byte(knownhosts.HashHostname("192.0.2.1") + " " + line))
	typ, v := putty(f, k.ec)
	f.Add([]byte("[SSH_Hostkeys]\n" + typ + "@22:192.0.2.1=" + v))
	f.Add([]byte("REGEDIT4\n[HKEY_CURRENT_USER\\Software\\SimonTatham\\PuTTY\\SshHostKeys]\n\"" + typ + "@22:192.0.2.1\"=\"" + v + "\""))
	f.Fuzz(func(t *testing.T, data []byte) {
		file, err := Read(data)
		if err != nil {
			return
		}
		got, err := file.Find(t.Context(), []Place{{Host: "192.0.2.1", Port: 22}})
		if err != nil {
			return
		}
		for _, k := range got[0].Keys {
			if _, err := ssh.ParsePublicKey(k.Marshal()); err != nil {
				t.Fatal(err)
			}
		}
	})
}
