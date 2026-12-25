package main

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"runtime"

	"github.com/lumarack/lumarack/internal/api"
	"github.com/lumarack/lumarack/internal/core/audit"
	"github.com/lumarack/lumarack/internal/core/vault"
)

const (
	// maxPEMBytes bounds a certificate chain or private key file.
	maxPEMBytes = 1 << 20
	// maxKeyFileBytes bounds the vault unseal key file (base64 of 32 bytes
	// and a newline).
	maxKeyFileBytes = 4 << 10
)

// readFile reads a regular file of at most limit bytes. With private set,
// it refuses a file that group or others can access (Unix; on Windows the
// ACL applies). The mode is checked on the open descriptor, so the file
// cannot be swapped between the check and the read.
func readFile(path string, limit int64, private bool) ([]byte, error) {
	f, err := os.Open(path) // #nosec G304 G703 -- the operator configures the path
	if err != nil {
		return nil, fmt.Errorf("opening %s: %w", path, err)
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("reading %s: %w", path, err)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", path)
	}
	if perm := info.Mode().Perm(); private && runtime.GOOS != "windows" && perm&0o077 != 0 {
		return nil, fmt.Errorf("%s is accessible to other users (mode %04o); restrict it with: chmod 600 %s",
			path, perm, path)
	}
	if private {
		if err := refuseForeignOwner(path, info); err != nil {
			return nil, err
		}
	}
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, fmt.Errorf("reading %s: %w", path, err)
	}
	if int64(len(data)) > limit {
		clear(data)
		return nil, fmt.Errorf("%s is larger than %d bytes", path, limit)
	}
	return data, nil
}

// refuseForeignOwner refuses a file owned by a user other than the
// server's or root, who could rewrite it or open its mode again (Unix;
// T9). info must come from the open descriptor.
func refuseForeignOwner(path string, info os.FileInfo) error {
	if uid, foreign := foreignOwner(info); foreign {
		return fmt.Errorf("%s is owned by uid %d, not by the server's user or root; give it to the server's user with chown",
			path, uid)
	}
	return nil
}

// loadCertificate reads the TLS certificate chain and its private key. The
// key file must be private (T39: a key readable by other users lets them
// impersonate the server).
func loadCertificate(certFile, keyFile string) (*tls.Certificate, error) {
	return loadNamedCertificate("tls", certFile, keyFile)
}

// loadNamedCertificate is loadCertificate for the settings under prefix,
// such as "bmc.tls", which name the files in errors.
func loadNamedCertificate(prefix, certFile, keyFile string) (*tls.Certificate, error) {
	certPEM, err := readFile(certFile, maxPEMBytes, false)
	if err != nil {
		return nil, fmt.Errorf("%s.cert_file: %w", prefix, err)
	}
	keyPEM, err := readFile(keyFile, maxPEMBytes, true)
	if err != nil {
		return nil, fmt.Errorf("%s.key_file: %w", prefix, err)
	}
	defer clear(keyPEM)
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		// X509KeyPair errors describe the PEM structure, never key bytes.
		return nil, fmt.Errorf("loading TLS certificate %s and key %s: %w", certFile, keyFile, err)
	}
	return &cert, nil
}

// keyFileUnsealer is what the startup unseal needs from the vault.
type keyFileUnsealer interface {
	Status(ctx context.Context) (vault.Status, error)
	PrepareUnsealWithKey(ctx context.Context, key []byte) (*vault.PendingUnseal, error)
}

// errKeyFileNoSlot is returned when a key file is configured but the vault
// cannot be unsealed with a key.
var errKeyFileNoSlot = errors.New("the vault has no key-mode unseal slot; remove vault.key_file from the configuration")

// unsealWithKeyFile unseals the vault with the key in path at startup (T9:
// the file must be private). Every attempt after the file is read is
// audited as vault.unseal by the startup actor. A success takes effect only
// after its event is written (G4), as in the API's unseal; if the write
// readKeyFile reads the vault's key file. The caller clears the key.
func readKeyFile(path string) ([]byte, error) {
	data, err := readFile(path, maxKeyFileBytes, true)
	if err != nil {
		return nil, fmt.Errorf("vault.key_file: %w", err)
	}
	defer clear(data)
	return vault.ParseKeyBytes(data)
}

// fails, the vault stays sealed and the server does not start.
func unsealWithKeyFile(ctx context.Context, v keyFileUnsealer, log api.AuditLog, path string, logger *slog.Logger) error {
	data, err := readFile(path, maxKeyFileBytes, true)
	if err != nil {
		return fmt.Errorf("vault.key_file: %w", err)
	}
	defer clear(data)
	record := func(result string) error {
		return log.Append(ctx, audit.Event{Target: "vault", Action: api.ActionVaultUnseal, Result: result,
			Details: map[string]any{"actor": "startup", "mode": string(vault.ModeKey)}})
	}
	// refuse records a failed attempt (best effort) and returns cause.
	refuse := func(result string, cause error) error {
		if aerr := record(result); aerr != nil {
			logger.Error("writing audit event", "action", api.ActionVaultUnseal, "err", aerr)
		}
		return cause
	}

	st, err := v.Status(ctx)
	if err != nil {
		return refuse("error", err)
	}
	switch st.State {
	case vault.StateUnsealed:
		return nil
	case vault.StateUninitialized:
		return refuse("failure", fmt.Errorf("vault.key_file %s: %w", path, errKeyFileNoSlot))
	}
	key, err := vault.ParseKeyBytes(data)
	if err != nil {
		return refuse("failure", fmt.Errorf("vault.key_file %s: %w", path, err))
	}
	defer clear(key)

	pending, err := v.PrepareUnsealWithKey(ctx, key)
	switch {
	case err == nil:
	case errors.Is(err, vault.ErrModeNotEnabled), errors.Is(err, vault.ErrNotInitialized):
		return refuse("failure", fmt.Errorf("vault.key_file %s: %w", path, errKeyFileNoSlot))
	case errors.Is(err, vault.ErrUnsealFailed):
		return refuse("failure", fmt.Errorf("vault.key_file %s does not unseal this vault", path))
	case errors.Is(err, vault.ErrAlreadyUnsealed):
		return nil
	default:
		return refuse("error", fmt.Errorf("unsealing with vault.key_file: %w", err))
	}
	if err := record("success"); err != nil {
		pending.Discard()
		return fmt.Errorf("writing audit event for the startup unseal: %w", err)
	}
	if err := pending.Commit(); err != nil {
		return fmt.Errorf("unsealing with vault.key_file: %w", err)
	}
	logger.Info("vault unsealed with key file", "path", path)
	return nil
}
