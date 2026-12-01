package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"log/slog"
	"math/big"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/lumarack/lumarack/internal/api"
	"github.com/lumarack/lumarack/internal/core/audit"
	"github.com/lumarack/lumarack/internal/core/vault"
)

// writeCertPair writes a self-signed certificate and its key (mode 0600)
// to dir and returns their paths.
func writeCertPair(t *testing.T, dir string) (certFile, keyFile string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("key: %v", err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "localhost"},
		DNSNames: []string{"localhost"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("certificate: %v", err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatalf("marshal key: %v", err)
	}
	certFile, keyFile = filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	if err := os.WriteFile(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatalf("write cert: %v", err)
	}
	if err := os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		t.Fatalf("write key: %v", err)
	}
	return certFile, keyFile
}

func TestReadFile(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	path := filepath.Join(dir, "f")
	if err := os.WriteFile(path, []byte("hello"), 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}
	if got, err := readFile(path, 5, true); err != nil || string(got) != "hello" {
		t.Fatalf("readFile = %q, %v", got, err)
	}
	if _, err := readFile(path, 4, true); err == nil || !strings.Contains(err.Error(), "larger than") {
		t.Fatalf("oversized file: %v", err)
	}
	if _, err := readFile(dir, 5, false); err == nil || !strings.Contains(err.Error(), "not a regular file") {
		t.Fatalf("directory: %v", err)
	}
	if _, err := readFile(filepath.Join(dir, "missing"), 5, false); err == nil {
		t.Fatal("missing file accepted")
	}
}

// T9: a private file that group or others can read or write is refused,
// naming the file and the fix.
func TestReadFileRefusesWidePermissions(t *testing.T) {
	t.Parallel()
	if runtime.GOOS == "windows" {
		t.Skip("file modes do not apply on Windows")
	}
	for _, mode := range []os.FileMode{0o640, 0o604, 0o620, 0o644} {
		path := filepath.Join(t.TempDir(), "unseal.key")
		if err := os.WriteFile(path, []byte(vault.NewKey()), 0o600); err != nil {
			t.Fatalf("write: %v", err)
		}
		if err := os.Chmod(path, mode); err != nil {
			t.Fatalf("chmod: %v", err)
		}
		_, err := readFile(path, maxKeyFileBytes, true)
		if err == nil || !strings.Contains(err.Error(), path) || !strings.Contains(err.Error(), "chmod 600") {
			t.Errorf("mode %04o: err = %v", mode, err)
		}
		if _, err := readFile(path, maxKeyFileBytes, false); err != nil {
			t.Errorf("mode %04o, not private: %v", mode, err)
		}
	}
}

func TestLoadCertificate(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	certFile, keyFile := writeCertPair(t, dir)
	if _, err := loadCertificate(certFile, keyFile); err != nil {
		t.Fatalf("load: %v", err)
	}
	if _, err := loadCertificate(keyFile, certFile); err == nil {
		t.Fatal("swapped files accepted")
	}
	if _, err := loadCertificate(certFile, filepath.Join(dir, "missing")); err == nil ||
		!strings.Contains(err.Error(), "tls.key_file") {
		t.Fatalf("missing key: %v", err)
	}
	if runtime.GOOS != "windows" {
		if err := os.Chmod(keyFile, 0o644); err != nil { // #nosec G302 -- the test needs a readable key
			t.Fatalf("chmod: %v", err)
		}
		if _, err := loadCertificate(certFile, keyFile); err == nil || !strings.Contains(err.Error(), "chmod 600") {
			t.Fatalf("world-readable key: %v", err)
		}
	}
}

// recordingAudit keeps appended events, or fails every append.
type recordingAudit struct {
	events []audit.Event
	fail   bool
}

func (a *recordingAudit) Append(_ context.Context, e audit.Event) error {
	if a.fail {
		return errors.New("audit down")
	}
	a.events = append(a.events, e)
	return nil
}

var _ api.AuditLog = (*recordingAudit)(nil)

// newKeyVault returns a vault in a fresh database, initialized with the
// given unseal methods and sealed, and the key's encoding.
func newKeyVault(t *testing.T, withKey bool) (*vault.Service, string) {
	t.Helper()
	db, err := openStore(t.Context(), t.TempDir())
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	v := vault.New(db.DB)
	encoded := vault.NewKey()
	opts := vault.InitOptions{Passphrase: []byte("vault passphrase!")}
	if withKey {
		key, err := vault.ParseKey(encoded)
		if err != nil {
			t.Fatalf("parse key: %v", err)
		}
		opts.Key = key
	}
	if err := v.Initialize(t.Context(), opts); err != nil {
		t.Fatalf("initialize: %v", err)
	}
	v.Seal()
	return v, encoded
}

func writeKeyFile(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "unseal.key")
	if err := os.WriteFile(path, []byte(content+"\n"), 0o600); err != nil {
		t.Fatalf("write key: %v", err)
	}
	return path
}

func vaultState(t *testing.T, v *vault.Service) vault.State {
	t.Helper()
	st, err := v.Status(t.Context())
	if err != nil {
		t.Fatalf("status: %v", err)
	}
	return st.State
}

func TestUnsealWithKeyFile(t *testing.T) {
	t.Parallel()

	t.Run("success is audited", func(t *testing.T) {
		t.Parallel()
		v, key := newKeyVault(t, true)
		var logs bytes.Buffer
		log := &recordingAudit{}
		path := writeKeyFile(t, key)
		if err := unsealWithKeyFile(t.Context(), v, log, path, slog.New(slog.NewTextHandler(&logs, nil))); err != nil {
			t.Fatalf("unseal: %v", err)
		}
		if vaultState(t, v) != vault.StateUnsealed {
			t.Fatal("vault still sealed")
		}
		if len(log.events) != 1 || log.events[0].Action != api.ActionVaultUnseal || log.events[0].Result != "success" ||
			log.events[0].Details["actor"] != "startup" {
			t.Fatalf("events = %+v", log.events)
		}
		if strings.Contains(logs.String(), key) {
			t.Fatal("key in the log")
		}
	})

	t.Run("wrong key is audited and stops the server", func(t *testing.T) {
		t.Parallel()
		v, _ := newKeyVault(t, true)
		log := &recordingAudit{}
		err := unsealWithKeyFile(t.Context(), v, log, writeKeyFile(t, vault.NewKey()), slog.New(slog.DiscardHandler))
		if err == nil || !strings.Contains(err.Error(), "does not unseal") {
			t.Fatalf("err = %v", err)
		}
		if len(log.events) != 1 || log.events[0].Result != "failure" {
			t.Fatalf("events = %+v", log.events)
		}
		if vaultState(t, v) != vault.StateSealed {
			t.Fatal("vault unsealed with a wrong key")
		}
	})

	t.Run("failed audit leaves the vault sealed", func(t *testing.T) {
		t.Parallel()
		v, key := newKeyVault(t, true)
		err := unsealWithKeyFile(t.Context(), v, &recordingAudit{fail: true}, writeKeyFile(t, key), slog.New(slog.DiscardHandler))
		if err == nil {
			t.Fatal("unseal succeeded without an audit event")
		}
		if vaultState(t, v) != vault.StateSealed {
			t.Fatal("vault unsealed without an audit event")
		}
	})

	t.Run("vault without key slot", func(t *testing.T) {
		t.Parallel()
		v, key := newKeyVault(t, false)
		log := &recordingAudit{}
		err := unsealWithKeyFile(t.Context(), v, log, writeKeyFile(t, key), slog.New(slog.DiscardHandler))
		if !errors.Is(err, errKeyFileNoSlot) {
			t.Fatalf("err = %v, want errKeyFileNoSlot", err)
		}
		if len(log.events) != 1 || log.events[0].Result != "failure" {
			t.Fatalf("events = %+v", log.events)
		}
	})

	t.Run("uninitialized vault", func(t *testing.T) {
		t.Parallel()
		db, err := openStore(t.Context(), t.TempDir())
		if err != nil {
			t.Fatalf("open: %v", err)
		}
		t.Cleanup(func() { _ = db.Close() })
		log := &recordingAudit{}
		err = unsealWithKeyFile(t.Context(), vault.New(db.DB), log, writeKeyFile(t, vault.NewKey()), slog.New(slog.DiscardHandler))
		if !errors.Is(err, errKeyFileNoSlot) {
			t.Fatalf("err = %v, want errKeyFileNoSlot", err)
		}
		if len(log.events) != 1 || log.events[0].Result != "failure" {
			t.Fatalf("events = %+v", log.events)
		}
	})

	t.Run("malformed key file", func(t *testing.T) {
		t.Parallel()
		v, _ := newKeyVault(t, true)
		log := &recordingAudit{}
		err := unsealWithKeyFile(t.Context(), v, log, writeKeyFile(t, "not base64!"), slog.New(slog.DiscardHandler))
		if !errors.Is(err, vault.ErrInvalidKey) || strings.Contains(err.Error(), "not base64!") {
			t.Fatalf("err = %v", err)
		}
		if len(log.events) != 1 || log.events[0].Result != "failure" {
			t.Fatalf("events = %+v", log.events)
		}
	})
}
