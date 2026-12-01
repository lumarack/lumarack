package vault

import (
	"bytes"
	"encoding/hex"
	"errors"
	"testing"

	"golang.org/x/crypto/argon2"
)

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("bad hex %q: %v", s, err)
	}
	return b
}

// Test case 16 of the GCM specification (McGrew and Viega), AES-256.
func TestAESGCMKnownVector(t *testing.T) {
	t.Parallel()
	key := mustHex(t, "feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308")
	nonce := mustHex(t, "cafebabefacedbaddecaf888")
	plaintext := mustHex(t, "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a721c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39")
	aad := mustHex(t, "feedfacedeadbeeffeedfacedeadbeefabaddad2")
	want := mustHex(t, "522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662"+
		"76fc6ece0f4e1768cddf8853bb2d551b")

	gcm, err := newGCM(key)
	if err != nil {
		t.Fatalf("newGCM: %v", err)
	}
	if got := gcm.Seal(nil, nonce, plaintext, aad); !bytes.Equal(got, want) {
		t.Fatalf("ciphertext = %x, want %x", got, want)
	}
	got, err := decrypt(key, nonce, want, aad)
	if err != nil || !bytes.Equal(got, plaintext) {
		t.Fatalf("decrypt = %x, %v; want the plaintext", got, err)
	}
}

// Argon2id vector from the reference implementation's test suite
// (phc-winner-argon2, version 0x13, t=2, m=64 MiB, p=1).
func TestArgon2idKnownVector(t *testing.T) {
	t.Parallel()
	p := kdfParams{Algorithm: argon2idName, Version: argon2.Version, Salt: []byte("somesalt"), Time: 2, MemoryKiB: 1 << 16, Threads: 1}
	want := mustHex(t, "09316115d5cf24ed5a15a31a3ba326e5cf32edc24702987c02b6566f61913cf7")
	if got := p.deriveKEK([]byte("password")); !bytes.Equal(got, want) {
		t.Fatalf("argon2id = %x, want %x", got, want)
	}
}

func TestEncryptRejectsTampering(t *testing.T) {
	t.Parallel()
	key := bytes.Repeat([]byte{7}, keySize)
	nonce, ct, err := encrypt(key, []byte("root:calvin"), []byte("secret-1"))
	if err != nil {
		t.Fatalf("encrypt: %v", err)
	}

	flip := func(b []byte, i int) []byte {
		c := bytes.Clone(b)
		c[i] ^= 1
		return c
	}
	tests := map[string]func() ([]byte, error){
		"ciphertext": func() ([]byte, error) { return decrypt(key, nonce, flip(ct, 0), []byte("secret-1")) },
		"tag":        func() ([]byte, error) { return decrypt(key, nonce, flip(ct, len(ct)-1), []byte("secret-1")) },
		"nonce":      func() ([]byte, error) { return decrypt(key, flip(nonce, 0), ct, []byte("secret-1")) },
		"short nonce": func() ([]byte, error) {
			return decrypt(key, nonce[:8], ct, []byte("secret-1"))
		},
		"other record": func() ([]byte, error) { return decrypt(key, nonce, ct, []byte("secret-2")) },
		"other key":    func() ([]byte, error) { return decrypt(flip(key, 0), nonce, ct, []byte("secret-1")) },
	}
	for name, fn := range tests {
		if _, err := fn(); !errors.Is(err, errDecrypt) {
			t.Errorf("%s: err = %v, want errDecrypt", name, err)
		}
	}
}

func TestWrappedDEKIsBoundToMode(t *testing.T) {
	t.Parallel()
	kek := bytes.Repeat([]byte{1}, keySize)
	dek := bytes.Repeat([]byte{2}, keySize)
	wrapped, err := wrapDEK(kek, dek, ModeKey)
	if err != nil {
		t.Fatalf("wrap: %v", err)
	}
	if _, err := unwrapDEK(kek, wrapped, ModePassphrase); err == nil {
		t.Fatal("key-mode wrap opened as passphrase mode")
	}
	if _, err := unwrapDEK(kek, wrapped[:5], ModeKey); err == nil {
		t.Fatal("truncated wrap opened")
	}
	got, err := unwrapDEK(kek, wrapped, ModeKey)
	if err != nil || !bytes.Equal(got, dek) {
		t.Fatalf("unwrap = %x, %v", got, err)
	}
}

func TestParseKDFParamsFloor(t *testing.T) {
	t.Parallel()
	good := newKDFParams(defaultCost)
	if defaultCost.Time < minCost.Time || defaultCost.MemoryKiB < minCost.MemoryKiB || defaultCost.Threads < minCost.Threads {
		t.Fatal("default KDF cost is below the floor")
	}

	tests := map[string]func(p *kdfParams){
		"low time":    func(p *kdfParams) { p.Time = minCost.Time - 1 },
		"low memory":  func(p *kdfParams) { p.MemoryKiB = minCost.MemoryKiB - 1 },
		"no threads":  func(p *kdfParams) { p.Threads = 0 },
		"short salt":  func(p *kdfParams) { p.Salt = p.Salt[:8] },
		"other alg":   func(p *kdfParams) { p.Algorithm = "argon2i" },
		"old version": func(p *kdfParams) { p.Version = 0x10 },
	}
	for name, mutate := range tests {
		p := good
		mutate(&p)
		raw := mustJSON(t, p)
		if _, err := parseKDFParams(raw, minCost); !errors.Is(err, ErrWeakKDF) {
			t.Errorf("%s: err = %v, want ErrWeakKDF", name, err)
		}
	}
	ceiling := map[string]func(p *kdfParams){
		"huge time":    func(p *kdfParams) { p.Time = maxCost.Time + 1 },
		"huge memory":  func(p *kdfParams) { p.MemoryKiB = maxCost.MemoryKiB + 1 },
		"many threads": func(p *kdfParams) { p.Threads = maxCost.Threads + 1 },
		"long salt":    func(p *kdfParams) { p.Salt = make([]byte, maxSaltSize+1) },
	}
	for name, mutate := range ceiling {
		p := good
		mutate(&p)
		if _, err := parseKDFParams(mustJSON(t, p), minCost); !errors.Is(err, ErrInvalidKDF) {
			t.Errorf("%s: err = %v, want ErrInvalidKDF", name, err)
		}
	}
	if _, err := parseKDFParams([]byte("not json"), minCost); !errors.Is(err, ErrInvalidKDF) {
		t.Errorf("malformed: err = %v, want ErrInvalidKDF", err)
	}
	if _, err := parseKDFParams(mustJSON(t, good), minCost); err != nil {
		t.Fatalf("default params rejected: %v", err)
	}
	if _, err := parseKDFParams([]byte("{}"), minCost); !errors.Is(err, ErrWeakKDF) {
		t.Fatalf("empty params: err = %v, want ErrWeakKDF", err)
	}
}

func TestParseKey(t *testing.T) {
	t.Parallel()
	key, err := ParseKey(NewKey() + "\n")
	if err != nil || len(key) != keySize {
		t.Fatalf("ParseKey(NewKey()) = %d bytes, %v", len(key), err)
	}
	enc := NewKey()
	fromBytes, err := ParseKeyBytes([]byte("  " + enc + "\r\n"))
	want, _ := ParseKey(enc)
	if err != nil || !bytes.Equal(fromBytes, want) {
		t.Fatalf("ParseKeyBytes = %x, %v; want %x", fromBytes, err, want)
	}
	for _, bad := range []string{"", "not base64!", "c2hvcnQ=", NewKey() + NewKey()} {
		if _, err := ParseKey(bad); !errors.Is(err, ErrInvalidKey) {
			t.Errorf("ParseKey(%q) err = %v, want ErrInvalidKey", bad, err)
		}
		if _, err := ParseKeyBytes([]byte(bad)); !errors.Is(err, ErrInvalidKey) {
			t.Errorf("ParseKeyBytes(%q) err = %v, want ErrInvalidKey", bad, err)
		}
	}
}

// PrepareUnsealWithKey installs nothing until Commit; Discard leaves the
// vault sealed.
func TestPrepareUnsealWithKey(t *testing.T) {
	t.Parallel()
	enc := NewKey()
	key, _ := ParseKey(enc)
	v, _ := newTestVault(t)
	if err := v.Initialize(t.Context(), InitOptions{Key: key}); err != nil {
		t.Fatalf("initialize: %v", err)
	}
	v.Seal()
	p, err := v.PrepareUnsealWithKey(t.Context(), key)
	if err != nil {
		t.Fatalf("prepare: %v", err)
	}
	if v.unsealed() {
		t.Fatal("unsealed before Commit")
	}
	p.Discard()
	if v.unsealed() || !errors.Is(p.Commit(), ErrSealed) {
		t.Fatal("discarded unseal took effect")
	}
	if _, err := v.PrepareUnsealWithKey(t.Context(), make([]byte, keySize)); !errors.Is(err, ErrUnsealFailed) {
		t.Fatalf("wrong key: %v", err)
	}
	p, err = v.PrepareUnsealWithKey(t.Context(), key)
	if err != nil || p.Commit() != nil || !v.unsealed() {
		t.Fatalf("prepare and commit: %v", err)
	}
}
