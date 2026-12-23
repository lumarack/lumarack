package vncauth

import (
	"bytes"
	"encoding/hex"
	"errors"
	"go/parser"
	"go/token"
	"io"
	"io/fs"
	"path/filepath"
	"strings"
	"testing"
)

// script is a server: it sends in and keeps what it is sent.
type script struct {
	in  *bytes.Reader
	out bytes.Buffer
}

func (s *script) Read(p []byte) (int, error)  { return s.in.Read(p) }
func (s *script) Write(p []byte) (int, error) { return s.out.Write(p) }

func server(parts ...string) *script {
	return &script{in: bytes.NewReader([]byte(strings.Join(parts, "")))}
}

const challenge = "0123456789abcdef"

// vector is DES over challenge with the bit-reversed key of "password",
// computed with OpenSSL (key 0e86ceceeef64e26, -des-ecb -nopad).
const vector = "5645abeb5f1e6475e8feb11beb66ea19"

func TestAuthenticate(t *testing.T) {
	t.Parallel()
	ok := "\x00\x00\x00\x00"
	for name, tc := range map[string]struct {
		line string
		in   []string
		want error
		sent int // bytes sent after the version line
	}{
		"3.8 with a password": {"RFB 003.008\n", []string{"\x02\x01\x02", challenge, ok, "rest"}, nil, 1 + 16},
		"3.7 with a password": {"RFB 003.007\n", []string{"\x01\x02", challenge, ok, "rest"}, nil, 1 + 16},
		"3.3 with a password": {"RFB 003.003\n", []string{"\x00\x00\x00\x02", challenge, ok, "rest"}, nil, 16},
		"3.8 without one":     {"RFB 003.008\n", []string{"\x01\x01", ok, "rest"}, nil, 1},
		"3.7 without one":     {"RFB 003.007\n", []string{"\x01\x01", "rest"}, nil, 1},
		"wrong password":      {"RFB 003.008\n", []string{"\x01\x02", challenge, "\x00\x00\x00\x01", "rest"}, ErrRejected, 17},
		"refused":             {"RFB 003.008\n", []string{"\x00", "rest"}, ErrRejected, 0},
		"only other methods":  {"RFB 003.008\n", []string{"\x02\x05\x13", "rest"}, ErrUnsupported, 0},
		"other 3.3 method":    {"RFB 003.003\n", []string{"\x00\x00\x00\x09", "rest"}, ErrUnsupported, 0},
		"short challenge":     {"RFB 003.008\n", []string{"\x01\x02", "abc"}, ErrProtocol, 1},
		"not a version":       {"SSH-2.0-x\r\n\n", []string{"rest"}, ErrProtocol, -12},
	} {
		s := server(tc.in...)
		_, err := Authenticate(s, []byte(tc.line), []byte("password"))
		if !errors.Is(err, tc.want) {
			t.Errorf("%s: %v, want %v", name, err, tc.want)
			continue
		}
		if tc.sent >= 0 && s.out.Len() != 12+tc.sent {
			t.Errorf("%s: sent %q", name, s.out.Bytes())
		}
		if err == nil {
			if rest, _ := io.ReadAll(s); string(rest) != "rest" {
				t.Errorf("%s: read past the handshake, left %q", name, rest)
			}
		}
	}
}

// A vector made with another implementation, so that the key's bit order is
// not only checked against itself.
func TestRespondVector(t *testing.T) {
	t.Parallel()
	got, err := respond([]byte(challenge), []byte("password-and-more"))
	if err != nil {
		t.Fatal(err)
	}
	cut, _ := respond([]byte(challenge), []byte("password"))
	if !bytes.Equal(got, cut) {
		t.Error("more than 8 bytes of the password count")
	}
	if want := vector; hex.EncodeToString(got) != want {
		t.Errorf("got %x, want %s", got, want)
	}
}

func FuzzAuthenticate(f *testing.F) {
	f.Add([]byte("RFB 003.008\n"), []byte("\x02\x01\x02"+challenge+"\x00\x00\x00\x00"))
	f.Add([]byte("RFB 003.003\n"), []byte("\x00\x00\x00\x02"+challenge))
	f.Fuzz(func(t *testing.T, line, in []byte) {
		s := &script{in: bytes.NewReader(in)}
		_, _ = Authenticate(s, line, []byte("secret"))
		if s.out.Len() > 12+1+challengeSize {
			t.Fatalf("sent %d bytes", s.out.Len())
		}
		if bytes.Contains(s.out.Bytes(), []byte("secret")) {
			t.Fatal("the password was sent")
		}
	})
}

// DES is allowed here only.
func TestDESStaysHere(t *testing.T) {
	t.Parallel()
	root := filepath.Join("..", "..", "..", "..", "..")
	here := filepath.Join("internal", "core", "remotex", "internal", "vncauth", "vncauth.go")
	found := false
	for _, top := range []string{"cmd", "internal", "tools"} {
		err := filepath.WalkDir(filepath.Join(root, top), func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") {
				return err
			}
			f, err := parser.ParseFile(token.NewFileSet(), path, nil, parser.ImportsOnly)
			if err != nil {
				return err
			}
			for _, imp := range f.Imports {
				if imp.Path.Value != `"crypto/des"` {
					continue
				}
				if rel, _ := filepath.Rel(root, path); rel == here {
					found = true
				} else {
					t.Errorf("%s imports crypto/des", rel)
				}
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	if !found {
		t.Error("the scan found nothing to allow: it is checking nothing")
	}
}
