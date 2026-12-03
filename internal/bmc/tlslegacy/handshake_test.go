package tlslegacy

import (
	"context"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"regexp"
	"strings"
	"testing"
	"time"
)

func TestProfiles(t *testing.T) {
	t.Parallel()
	a, _, _ := rsaKeys(t)
	cert := selfSigned(t, a, 1)
	pin := Fingerprint(cert.Leaf)
	tests := []struct {
		server  string
		profile Profile
		version uint16
	}{
		{"tls13", Modern, tls.VersionTLS13},
		{"tls12", Modern, tls.VersionTLS12},
		{"tls10", Modern, 0},
		{"rsakex12", Modern, 0},
		{"tls13", Legacy, tls.VersionTLS13},
		{"tls12", Legacy, tls.VersionTLS12},
		{"tls10", Legacy, tls.VersionTLS10},
		{"rsakex12", Legacy, tls.VersionTLS12},
	}
	for _, tc := range tests {
		t.Run(tc.server+"/"+string(tc.profile), func(t *testing.T) {
			t.Parallel()
			conn, _ := pipeServer(t, serverConfig(cert, tc.server))
			c, st, err := Handshake(t.Context(), conn, Params{Profile: tc.profile, ServerName: "bmc.test", Pin: pin})
			if tc.version == 0 {
				if !errors.Is(err, ErrHandshake) || c != nil || st.Cert != nil || !CanFallBack(st, err) {
					t.Fatalf("modern against %s: conn %v, cert %v, err %v; want a handshake failure that may fall back",
						tc.server, c, st.Cert, err)
				}
				return
			}
			if err != nil {
				t.Fatalf("handshake: %v", err)
			}
			defer func() { _ = c.Close() }()
			if st.Version != tc.version || st.Profile != tc.profile || st.Cert == nil || st.SuiteName() == "" {
				t.Fatalf("state %+v (%s), want version %s", st, st.VersionName(), tls.VersionName(tc.version))
			}
			if tc.server == "rsakex12" && !strings.HasPrefix(st.SuiteName(), "TLS_RSA_WITH_AES_") {
				t.Fatalf("suite %s", st.SuiteName())
			}
		})
	}
}

func TestPin(t *testing.T) {
	t.Parallel()
	a, b, _ := rsaKeys(t)
	cert := selfSigned(t, a, 1)
	reissued := selfSigned(t, a, 2)
	other := selfSigned(t, b, 3)
	if Fingerprint(cert.Leaf) != Fingerprint(reissued.Leaf) || Describe(cert.Leaf).CertSHA256 == Describe(reissued.Leaf).CertSHA256 {
		t.Fatal("a re-issued certificate must keep the SPKI fingerprint and change the certificate hash")
	}
	tests := []struct {
		name   string
		served tls.Certificate
		pin    string
		want   error
	}{
		{"match", cert, Fingerprint(cert.Leaf), nil},
		{"re-issued with the same key", reissued, Fingerprint(cert.Leaf), nil},
		{"other key", other, Fingerprint(cert.Leaf), ErrPinMismatch},
		{"no pin", cert, "", ErrUnpinned},
		{"fingerprint prefix", cert, Fingerprint(cert.Leaf)[:20], ErrPinMismatch},
	}
	servers := []struct {
		kind    string
		profile Profile
	}{{"tls13", Modern}, {"tls12", Modern}, {"tls12", Legacy}, {"tls10", Legacy}, {"rsakex12", Legacy}}
	for _, tc := range tests {
		for _, sv := range servers {
			t.Run(tc.name+"/"+sv.kind+"/"+string(sv.profile), func(t *testing.T) {
				t.Parallel()
				conn, srv := pipeServer(t, serverConfig(tc.served, sv.kind))
				c, st, err := Handshake(t.Context(), conn, Params{Profile: sv.profile, Pin: tc.pin})
				if !errors.Is(err, tc.want) || (err == nil) != (tc.want == nil) {
					t.Fatalf("err %v, want %v", err, tc.want)
				}
				if st.Cert == nil || !st.Proven || Fingerprint(st.Cert) != Fingerprint(tc.served.Leaf) {
					t.Fatal("the presented certificate must be returned with proof of possession")
				}
				if err == nil {
					if c.Fingerprint() != tc.pin {
						t.Fatalf("conn fingerprint %q", c.Fingerprint())
					}
					_ = c.Close()
					return
				}
				if c != nil || CanFallBack(st, err) {
					t.Fatal("a refused certificate must give no connection and not fall back")
				}
				// The peer proved its key, then received nothing.
				if r := <-srv; r.err != nil || r.read != 0 {
					t.Fatalf("server: handshake %v, %d application bytes", r.err, r.read)
				}
			})
		}
	}
}

// An unproven certificate (the peer cannot sign with its key) is returned
// for display but not as Proven, and never falls back.
func TestUnprovenCertificate(t *testing.T) {
	t.Parallel()
	a, b, _ := rsaKeys(t)
	claimed := selfSigned(t, a, 1)
	// The server presents a's certificate but holds b's key.
	forged := tls.Certificate{Certificate: claimed.Certificate, PrivateKey: b, Leaf: claimed.Leaf}
	for _, kind := range []string{"tls13", "tls12"} {
		t.Run(kind, func(t *testing.T) {
			t.Parallel()
			conn, _ := pipeServer(t, serverConfig(forged, kind))
			_, st, err := Handshake(t.Context(), conn, Params{Profile: Modern})
			if !errors.Is(err, ErrHandshake) || st.Proven || st.Cert == nil || CanFallBack(st, err) {
				t.Fatalf("err %v, state %+v", err, st)
			}
		})
	}
}

func TestOversizedCertificate(t *testing.T) {
	t.Parallel()
	a, _, _ := rsaKeys(t)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "big"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		ExtraExtensions: []pkix.Extension{{Id: []int{1, 3, 6, 1, 4, 1, 99999, 1}, Value: make([]byte, MaxCertBytes)}}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &a.PublicKey, a)
	if err != nil {
		t.Fatal(err)
	}
	conn, _ := pipeServer(t, serverConfig(tls.Certificate{Certificate: [][]byte{der}, PrivateKey: a}, "tls13"))
	if _, st, err := Handshake(t.Context(), conn, Params{Profile: Modern, Pin: "x"}); !errors.Is(err, ErrCertificate) || st.Cert != nil {
		t.Fatalf("err %v", err)
	}
}

func TestZeroConn(t *testing.T) {
	t.Parallel()
	for _, c := range []*Conn{nil, {}, {pin: "SHA256:x"}} {
		if _, err := c.netConn(); !errors.Is(err, ErrUnpinned) {
			t.Fatalf("%+v: %v", c, err)
		}
		if c.Close() != nil {
			t.Fatal("Close")
		}
	}
}

func TestKeyTypes(t *testing.T) {
	t.Parallel()
	_, _, short := rsaKeys(t)
	tests := []struct {
		name string
		cert tls.Certificate
		want error
		kind string
	}{
		{"rsa 1024", selfSigned(t, short, 1), ErrKeyType, "RSA 1024"},
		{"ecdsa p256", selfSigned(t, ecKey(t, elliptic.P256()), 1), nil, "ECDSA P-256"},
		{"ecdsa p384", selfSigned(t, ecKey(t, elliptic.P384()), 1), nil, "ECDSA P-384"},
		{"ed25519", selfSigned(t, edKey(t), 1), nil, "Ed25519"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			conn, _ := pipeServer(t, serverConfig(tc.cert, "tls12"))
			c, st, err := Handshake(t.Context(), conn, Params{Profile: Modern, Pin: Fingerprint(tc.cert.Leaf)})
			if !errors.Is(err, tc.want) || (err == nil) != (tc.want == nil) {
				t.Fatalf("err %v, want %v", err, tc.want)
			}
			if c != nil {
				_ = c.Close()
			}
			if st.Cert == nil || Describe(st.Cert).KeyType != tc.kind {
				t.Fatalf("key type %q, want %q", Describe(st.Cert).KeyType, tc.kind)
			}
		})
	}

	// P-224 cannot sign a TLS handshake, so check the key rule directly
	// on a P-224 certificate signed by an RSA issuer.
	a, _, _ := rsaKeys(t)
	issuer := selfSigned(t, a, 9)
	k := ecKey(t, elliptic.P224())
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(10), Subject: pkix.Name{CommonName: "p224"},
		NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, issuer.Leaf, &k.PublicKey, a)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	if !errors.Is(checkKey(leaf), ErrKeyType) {
		t.Fatal("P-224 accepted")
	}
}

func TestHandshakeBounds(t *testing.T) {
	t.Parallel()
	t.Run("silent server times out", func(t *testing.T) {
		t.Parallel()
		c, s := netPipe(t)
		_ = s // never reads
		start := time.Now()
		_, st, err := Handshake(t.Context(), c, Params{Profile: Modern, Timeout: 100 * time.Millisecond})
		if !errors.Is(err, ErrTimeout) || CanFallBack(st, err) {
			t.Fatalf("err %v", err)
		}
		if time.Since(start) > 5*time.Second {
			t.Fatal("the timeout did not bound the handshake")
		}
	})
	t.Run("cancelled context", func(t *testing.T) {
		t.Parallel()
		c, _ := netPipe(t)
		ctx, cancel := context.WithCancel(t.Context())
		time.AfterFunc(50*time.Millisecond, cancel)
		_, st, err := Handshake(ctx, c, Params{Profile: Modern})
		if !errors.Is(err, context.Canceled) || CanFallBack(st, err) {
			t.Fatalf("err %v", err)
		}
	})
	t.Run("unknown profile", func(t *testing.T) {
		t.Parallel()
		c, _ := netPipe(t)
		if _, _, err := Handshake(t.Context(), c, Params{Profile: "sslv3"}); !errors.Is(err, ErrProfile) {
			t.Fatalf("err %v", err)
		}
	})
}

func TestServerName(t *testing.T) {
	t.Parallel()
	a, _, _ := rsaKeys(t)
	cert := selfSigned(t, a, 1)
	for name, want := range map[string]string{"bmc.example": "bmc.example", "10.0.0.5": "", "fd00::5": ""} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			seen := make(chan string, 1)
			cfg := serverConfig(cert, "tls13")
			cfg.GetConfigForClient = func(h *tls.ClientHelloInfo) (*tls.Config, error) {
				seen <- h.ServerName
				return nil, nil
			}
			conn, _ := pipeServer(t, cfg)
			c, _, err := Handshake(t.Context(), conn, Params{Profile: Modern, ServerName: name, Pin: Fingerprint(cert.Leaf)})
			if err != nil {
				t.Fatal(err)
			}
			_ = c.Close()
			if got := <-seen; got != want {
				t.Fatalf("SNI %q, want %q", got, want)
			}
		})
	}
}

func TestProfileConfigs(t *testing.T) {
	t.Parallel()
	m := clientConfig(Modern, "", nil)
	if m.MinVersion != tls.VersionTLS12 || m.CipherSuites != nil {
		t.Fatalf("modern: min %x, suites %v", m.MinVersion, m.CipherSuites)
	}
	l := clientConfig(Legacy, "", nil)
	if l.MinVersion != tls.VersionTLS10 || l.MaxVersion != tls.VersionTLS13 {
		t.Fatalf("legacy: min %x, max %x", l.MinVersion, l.MaxVersion)
	}
	for _, id := range l.CipherSuites {
		name := tls.CipherSuiteName(id)
		if strings.Contains(name, "RC4") || strings.Contains(name, "3DES") || strings.HasSuffix(name, "CBC_SHA256") || strings.HasPrefix(name, "0x") {
			t.Errorf("legacy enables %s", name)
		}
	}
	if Profile("").Valid() || !Modern.Valid() || !Legacy.Valid() {
		t.Fatal("Valid")
	}
}

func TestDescribe(t *testing.T) {
	t.Parallel()
	a, _, _ := rsaKeys(t)
	cert := selfSigned(t, a, 42)
	d := Describe(cert.Leaf)
	if !regexp.MustCompile(`^SHA256:[A-Za-z0-9+/]{43}$`).MatchString(d.Fingerprint) {
		t.Errorf("fingerprint %q", d.Fingerprint)
	}
	if !regexp.MustCompile(`^([0-9A-F]{2}:){31}[0-9A-F]{2}$`).MatchString(d.CertSHA256) {
		t.Errorf("certificate SHA-256 %q", d.CertSHA256)
	}
	if d.KeyType != "RSA 2048" || d.Serial != "42" || !strings.Contains(d.Subject, "CN=bmc.test") || d.Subject != d.Issuer {
		t.Errorf("describe %+v", d)
	}
}
