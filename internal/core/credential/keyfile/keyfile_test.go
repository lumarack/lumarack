package keyfile

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/lumarack/lumarack/internal/core/credential/keyfile/keyfiletest"
)

const pass = "correct horse"

func edKey(t testing.TB) ed25519.PrivateKey {
	t.Helper()
	_, k, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func rsaKey(t testing.TB, bits int) *rsa.PrivateKey {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func openssh(t testing.TB, key any, passphrase string) []byte {
	t.Helper()
	var b *pem.Block
	var err error
	if passphrase == "" {
		b, err = ssh.MarshalPrivateKey(key, "a comment")
	} else {
		b, err = ssh.MarshalPrivateKeyWithPassphrase(key, "a comment", []byte(passphrase))
	}
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(b)
}

func publicBytes(t testing.TB, key any) []byte {
	t.Helper()
	s, err := ssh.NewSignerFromKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return s.PublicKey().Marshal()
}

// TestReadAndOpen: every accepted format gives back the key that was written,
// and shows its public half and whether it is locked before it is opened.
func TestReadAndOpen(t *testing.T) {
	t.Parallel()
	keys := map[string]any{"ed25519": edKey(t), "rsa2048": rsaKey(t, 2048), "rsa3072": rsaKey(t, 3072)}
	// A seed that ends in zeros, which PuTTY leaves out.
	keys["ed25519 short"] = ed25519.NewKeyFromSeed(append(bytes.Repeat([]byte{7}, 29), 0, 0, 0))
	for name, key := range keys {
		files := map[string]struct {
			data   []byte
			format string
			locked bool
		}{
			"ppk2":           {keyfiletest.Write(key, keyfiletest.PPK{Version: 2, Comment: "c"}), FormatPPK2, false},
			"ppk2 locked":    {keyfiletest.Write(key, keyfiletest.PPK{Version: 2, Comment: "c", Passphrase: pass}), FormatPPK2, true},
			"ppk3":           {keyfiletest.Write(key, keyfiletest.PPK{Version: 3, Comment: "c"}), FormatPPK3, false},
			"ppk3 locked":    {keyfiletest.Write(key, keyfiletest.PPK{Version: 3, Comment: "c", Passphrase: pass}), FormatPPK3, true},
			"ppk3 argon2i":   {keyfiletest.Write(key, keyfiletest.PPK{Version: 3, Comment: "c", Passphrase: pass, KDF: "Argon2i"}), FormatPPK3, true},
			"ppk3 unix":      {keyfiletest.Write(key, keyfiletest.PPK{Version: 3, Comment: "", Passphrase: pass, Newline: "\n"}), FormatPPK3, true},
			"openssh":        {openssh(t, key, ""), FormatOpenSSH, false},
			"openssh locked": {openssh(t, key, pass), FormatOpenSSH, true},
		}
		for kind, f := range files {
			t.Run(name+"/"+kind, func(t *testing.T) {
				t.Parallel()
				got, err := Read(f.data)
				if err != nil {
					t.Fatal(err)
				}
				want := publicBytes(t, key)
				if got.Format != f.format || got.Locked != f.locked || !bytes.Equal(got.public.Marshal(), want) {
					t.Fatalf("file %+v", got)
				}
				if f.locked {
					for wrong, wantErr := range map[string]error{"": ErrNeedsPassphrase, "wrong": ErrPassphrase, pass + " ": ErrPassphrase,
						strings.Repeat("x", MaxPassphraseBytes+1): ErrPassphrase} {
						if k, err := got.Open([]byte(wrong)); !errors.Is(err, wantErr) || k != nil {
							t.Fatalf("passphrase %.8q: %v, %v", wrong, k, err)
						}
					}
				}
				k, err := got.Open([]byte(pass))
				if err != nil {
					t.Fatal(err)
				}
				if !bytes.Equal(k.Public.Marshal(), want) || !bytes.Equal(publicBytes(t, k.Private), want) {
					t.Fatal("another key")
				}
				stored, err := k.PEM()
				if err != nil {
					t.Fatal(err)
				}
				again, err := ssh.ParsePrivateKey(stored)
				if err != nil || !bytes.Equal(again.PublicKey().Marshal(), want) || bytes.Contains(stored, []byte("comment")) {
					t.Fatalf("stored form: %v", err)
				}
			})
		}
	}
}

func TestPEM(t *testing.T) {
	t.Parallel()
	key := rsaKey(t, 2048)
	plain := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: marshalPKCS1(key)})
	f, err := Read(plain)
	if err != nil || f.Format != FormatPEM || f.Locked {
		t.Fatalf("%+v, %v", f, err)
	}
	k, err := f.Open(nil)
	if err != nil || !bytes.Equal(k.Public.Marshal(), publicBytes(t, key)) {
		t.Fatal(err)
	}
	old := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: marshalPKCS1(key),
		Headers: map[string]string{"Proc-Type": "4,ENCRYPTED", "DEK-Info": "AES-128-CBC,00"}})
	for name, data := range map[string][]byte{"old": old, "pkcs8": pem.EncodeToMemory(&pem.Block{Type: "ENCRYPTED PRIVATE KEY", Bytes: []byte{1}})} {
		if _, err := Read(data); !errors.Is(err, ErrOldPEM) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// change returns the file with one text replaced.
func change(t *testing.T, data []byte, old, with string) []byte {
	t.Helper()
	if !bytes.Contains(data, []byte(old)) {
		t.Fatalf("no %q in the file", old)
	}
	return bytes.Replace(data, []byte(old), []byte(with), 1)
}

// TestRefused: what is damaged, too costly or of another kind is refused with
// a constant error, without deriving a key.
func TestRefused(t *testing.T) {
	t.Parallel()
	ed := edKey(t)
	v3 := keyfiletest.Write(ed, keyfiletest.PPK{Version: 3, Comment: "note", Passphrase: pass})
	ec, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for name, tc := range map[string]struct {
		data []byte
		want error
	}{
		"empty":             {nil, ErrFormat},
		"text":              {[]byte("hello"), ErrFormat},
		"too large":         {append(bytes.Clone(v3), bytes.Repeat([]byte("\n"), MaxFileBytes)...), ErrFormat},
		"public key":        {[]byte("ssh-ed25519 AAAA x"), ErrFormat},
		"version 1":         {change(t, v3, "File-3", "File-1"), ErrFormat},
		"version 4":         {change(t, v3, "File-3", "File-4"), ErrFormat},
		"dss":               {change(t, v3, "ssh-ed25519", "ssh-dss"), ErrKeyType},
		"ecdsa":             {openssh(t, ec, ""), ErrKeyType},
		"ecdsa locked":      {openssh(t, ec, pass), ErrKeyType},
		"type swapped":      {change(t, v3, "ssh-ed25519", "ssh-rsa"), ErrDamaged},
		"cipher":            {change(t, v3, "aes256-cbc", "des-cbc"), ErrCipher},
		"argon2d":           {change(t, v3, "Argon2id", "Argon2d"), ErrArgon2d},
		"kdf":               {change(t, v3, "Argon2id", "scrypt"), ErrCipher},
		"memory":            {change(t, v3, "Memory: 1024", "Memory: 4194304"), ErrTooCostly},
		"memory overflow":   {change(t, v3, "Memory: 1024", "Memory: 9999999999"), ErrTooCostly},
		"memory digits":     {change(t, v3, "Memory: 1024", "Memory: 99999999999"), ErrDamaged},
		"memory sign":       {change(t, v3, "Memory: 1024", "Memory: -1024"), ErrDamaged},
		"no memory":         {change(t, v3, "Memory: 1024", "Memory: 0"), ErrDamaged},
		"passes":            {change(t, v3, "Passes: 2", "Passes: 20000"), ErrTooCostly},
		"passes and memory": {change(t, change(t, v3, "Passes: 2", "Passes: 9000"), "Memory: 1024", "Memory: 131072"), ErrTooCostly},
		"no passes":         {change(t, v3, "Passes: 2", "Passes: 0"), ErrDamaged},
		"lanes":             {change(t, v3, "Parallelism: 1", "Parallelism: 255"), ErrTooCostly},
		"no lanes":          {change(t, v3, "Parallelism: 1", "Parallelism: 0"), ErrDamaged},
		"salt":              {change(t, v3, "Salt: 30", "Salt: zz"), ErrDamaged},
		"long salt":         {change(t, v3, "Salt: ", "Salt: "+strings.Repeat("00", 65)), ErrDamaged},
		"lines":             {change(t, v3, "Public-Lines: 2", "Public-Lines: 9999999"), ErrDamaged},
		"fewer lines":       {change(t, v3, "Public-Lines: 2", "Public-Lines: 1"), ErrDamaged},
		"cut":               {v3[:len(v3)-30], ErrDamaged},
		"more after it":     {append(bytes.Clone(v3), "Comment: x\r\n"...), ErrDamaged},
		"small rsa":         {keyfiletest.Write(weakRSA(t), keyfiletest.PPK{Version: 2}), ErrKeyType},
		"small rsa openssh": {openssh(t, weakRSA(t), pass), ErrKeyType},
		"rounds":            {rounds(t, openssh(t, ed, pass), maxBcryptRounds+1), ErrTooCostly},
		"rounds overflow":   {rounds(t, openssh(t, ed, pass), 1<<32-1), ErrTooCostly},
		"no rounds":         {rounds(t, openssh(t, ed, pass), 0), ErrDamaged},
		"text before":       {append([]byte("x\n"), openssh(t, ed, "")...), ErrFormat},
		"two keys":          {append(openssh(t, ed, ""), openssh(t, ed, "")...), ErrFormat},
	} {
		if f, err := Read(tc.data); !errors.Is(err, tc.want) || f != nil {
			t.Errorf("%s: %v, want %v", name, err, tc.want)
		}
	}
}

// TestChangedFile (T220): a change anywhere in a locked or plain .ppk is found
// before the key is used, also in the parts that are shown.
func TestChangedFile(t *testing.T) {
	t.Parallel()
	other := edKey(t)
	for _, version := range []int{2, 3} {
		for _, passphrase := range []string{"", pass} {
			o := keyfiletest.PPK{Version: version, Comment: "note", Passphrase: passphrase}
			data := keyfiletest.Write(edKey(t), o)
			want := ErrDamaged
			if passphrase != "" {
				want = ErrPassphrase
			}
			foreign := strings.Split(string(keyfiletest.Write(other, o)), "\r\n")
			lines := strings.Split(string(data), "\r\n")
			lines[4], lines[5] = foreign[4], foreign[5] // the public half
			for name, changed := range map[string][]byte{"comment": change(t, data, "note", "nota"), "public": []byte(strings.Join(lines, "\r\n"))} {
				f, err := Read(changed)
				if err != nil {
					t.Fatalf("%s: %v", name, err)
				}
				if _, err := f.Open([]byte(pass)); !errors.Is(err, want) {
					t.Errorf("v%d %q %s: %v, want %v", version, passphrase, name, err, want)
				}
			}
		}
	}
}

// TestCostBound: the most that a file may ask for stays bearable.
func TestCostBound(t *testing.T) {
	t.Parallel()
	if testing.Short() {
		t.Skip("slow")
	}
	f, err := Read(rounds(t, openssh(t, edKey(t), pass), maxBcryptRounds))
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	if _, err := f.Open([]byte("wrong")); !errors.Is(err, ErrPassphrase) {
		t.Fatal(err)
	}
	t.Logf("%d bcrypt rounds: %s", maxBcryptRounds, time.Since(start))
}

// rounds writes another number of bcrypt rounds into a locked OpenSSH key.
func rounds(t testing.TB, data []byte, n uint32) []byte {
	t.Helper()
	b, _ := pem.Decode(data)
	rest := b.Bytes[len(opensshMagic):]
	_, rest, _ = cutString(rest)
	_, rest, _ = cutString(rest)
	options, _, ok := cutString(rest)
	if !ok {
		t.Fatal("no options")
	}
	binary.BigEndian.PutUint32(options[len(options)-4:], n)
	return pem.EncodeToMemory(b)
}

// FuzzRead: no input makes the parser fail in another way than with one of
// its constant errors, nor ask for much memory.
func FuzzRead(f *testing.F) {
	ed := edKey(f)
	for _, v := range []int{2, 3} {
		f.Add(keyfiletest.Write(ed, keyfiletest.PPK{Version: v, Comment: "c"}))
		f.Add(keyfiletest.Write(ed, keyfiletest.PPK{Version: v, Comment: "c", Passphrase: pass}))
	}
	f.Add(keyfiletest.Write(rsaKey(f, 2048), keyfiletest.PPK{Version: 2}))
	f.Add(openssh(f, ed, ""))
	f.Add(openssh(f, ed, pass))
	known := []error{ErrFormat, ErrDamaged, ErrKeyType, ErrPassphrase, ErrNeedsPassphrase, ErrArgon2d, ErrTooCostly, ErrOldPEM, ErrCipher}
	isKnown := func(err error) bool {
		for _, k := range known {
			if err == k { //nolint:errorlint // the constant itself
				return true
			}
		}
		return false
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		file, err := Read(data)
		if err != nil {
			if file != nil || !isKnown(err) {
				t.Fatalf("%v", err)
			}
			return
		}
		if file.Locked {
			return // deriving a key is bounded, but slow for a fuzzer
		}
		k, err := file.Open(nil)
		if err != nil {
			if !isKnown(err) {
				t.Fatalf("%v", err)
			}
			return
		}
		if _, err := k.PEM(); err != nil {
			t.Fatal(err)
		}
	})
}

// FuzzPrivate: the decrypted half is a stranger's too, once they know the
// passphrase.
func FuzzPrivate(f *testing.F) {
	pub := publicBytes(f, rsaKey(f, 2048))
	f.Add([]byte{0, 0, 0, 1, 1, 0, 0, 0, 1, 1, 0, 0, 0, 1, 1})
	f.Fuzz(func(t *testing.T, plain []byte) {
		if k, err := openRSA(pub, plain); err == nil {
			t.Fatalf("opened %v", k)
		}
		if _, err := openEd25519(plain); err != nil && !errors.Is(err, ErrDamaged) {
			t.Fatal(err)
		}
	})
}

// TestNothingQuoted (T10): a file's content is in no error and in no printed
// form.
func TestNothingQuoted(t *testing.T) {
	t.Parallel()
	data := keyfiletest.Write(edKey(t), keyfiletest.PPK{Version: 3, Comment: "SECRET-COMMENT", Passphrase: pass})
	f, err := Read(data)
	if err != nil {
		t.Fatal(err)
	}
	_, err = f.Open([]byte("SECRET-PASS"))
	if err == nil || strings.Contains(fmt.Sprint(err), "SECRET") {
		t.Fatalf("%v", err)
	}
}
