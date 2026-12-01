package main

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/lumarack/lumarack/internal/core/audit"
	"github.com/lumarack/lumarack/internal/core/auth"
)

func noVault(context.Context, []byte) error { return nil }

// bannerToken returns the token from the marked block, and the console
// output with the block removed.
func bannerToken(t *testing.T, console string) (token, rest string) {
	t.Helper()
	const top, bottom = "==== LUMARACK FIRST-RUN SETUP ====", "\n=================================================================="
	start := strings.Index(console, top)
	if start < 0 {
		t.Fatalf("no setup block in console output: %q", console)
	}
	start = strings.LastIndex(console[:start], "\n") + 1
	end := strings.Index(console[start:], bottom)
	if end < 0 {
		t.Fatal("setup block not closed")
	}
	end += start + len(bottom)
	for _, line := range strings.Split(console[start:end], "\n") {
		if strings.HasPrefix(line, "    ") {
			token = strings.TrimSpace(line)
		}
	}
	if token == "" {
		t.Fatal("no token in setup block")
	}
	return token, console[:start] + console[end:]
}

func TestPrepareSetup(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	dir := t.TempDir()
	db, err := openStore(ctx, dir)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	cfg := config{listen: "127.0.0.1:8443", dataDir: dir}

	// A leftover token file from T1.2a is deleted.
	legacy := filepath.Join(dir, legacySetupTokenFile)
	if err := os.WriteFile(legacy, []byte("old"), 0o600); err != nil {
		t.Fatalf("seed: %v", err)
	}

	start := func(users *auth.Service) (token string) {
		t.Helper()
		var console, logs bytes.Buffer
		if err := prepareSetup(ctx, users, cfg, slog.New(slog.NewJSONHandler(&logs, nil)), &console); err != nil {
			t.Fatalf("prepare: %v", err)
		}
		token, rest := bannerToken(t, console.String())
		if strings.Contains(rest, token) || strings.Contains(logs.String(), token) {
			t.Fatal("setup token appears outside the marked block")
		}
		if !strings.Contains(logs.String(), "setup token issued") || !strings.Contains(logs.String(), "expires_at") {
			t.Fatalf("log = %s", logs.String())
		}
		return token
	}

	first := start(auth.New(db.DB, noVault, audit.New(db.DB)))
	if _, err := os.Stat(legacy); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("leftover token file: %v", err)
	}

	// A restart issues a new token; the old one dies with the old process.
	users := auth.New(db.DB, noVault, audit.New(db.DB))
	second := start(users)
	if first == second {
		t.Fatal("restart reused the token")
	}
	req := auth.SetupRequest{Token: first, SetupInput: auth.SetupInput{
		Username: "admin", Password: []byte("a long enough password"), VaultPassphrase: []byte("vault passphrase!")}}
	if _, _, err := users.CompleteSetup(ctx, req); !errors.Is(err, auth.ErrInvalidSetupCode) {
		t.Fatalf("token from the earlier start: %v", err)
	}
	req.Token = second
	if _, _, err := users.CompleteSetup(ctx, req); err != nil {
		t.Fatalf("setup with the printed token: %v", err)
	}

	// Once setup is complete: no token, and any listen address is allowed.
	var console, logs bytes.Buffer
	cfg.listen = "0.0.0.0:8443"
	if err := prepareSetup(ctx, auth.New(db.DB, noVault, audit.New(db.DB)), cfg, slog.New(slog.NewTextHandler(&logs, nil)), &console); err != nil {
		t.Fatalf("prepare after setup: %v", err)
	}
	if console.Len() != 0 || strings.Contains(logs.String(), "setup token") {
		t.Fatalf("token issued after setup: %q %q", console.String(), logs.String())
	}
}

// Web setup off loopback needs TLS or a trusted proxy (T1.7b); without
// either, a non-loopback listen on an empty data directory is refused
// before a token is printed. The token stays required everywhere.
func TestPrepareSetupOffLoopback(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	proxies := []netip.Prefix{netip.MustParsePrefix("10.0.0.1/32")}
	tests := []struct {
		name      string
		cfg       config
		wantToken bool
	}{
		{name: "plain http", cfg: config{listen: "0.0.0.0:8443"}},
		{name: "plain http ipv6", cfg: config{listen: "[::]:8443"}},
		{name: "plain http host name", cfg: config{listen: "lumarack.example.com:8443"}},
		{name: "tls", cfg: config{listen: "0.0.0.0:8443", tlsCertFile: "c.pem", tlsKeyFile: "k.pem"}, wantToken: true},
		{name: "trusted proxy", cfg: config{listen: "192.0.2.10:8080", trustedProxies: proxies}, wantToken: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			db, err := openStore(ctx, dir)
			if err != nil {
				t.Fatalf("open: %v", err)
			}
			t.Cleanup(func() { _ = db.Close() })
			tc.cfg.dataDir = dir
			users := auth.New(db.DB, noVault, audit.New(db.DB))
			var console bytes.Buffer
			err = prepareSetup(ctx, users, tc.cfg, slog.New(slog.DiscardHandler), &console)
			if !tc.wantToken {
				if !errors.Is(err, errSetupNeedsLoopback) || console.Len() != 0 {
					t.Fatalf("err = %v, console %q; want errSetupNeedsLoopback and no token", err, console.String())
				}
				return
			}
			if err != nil {
				t.Fatalf("prepare: %v", err)
			}
			token, _ := bannerToken(t, console.String())
			req := auth.SetupRequest{Token: "wrong-" + token, SetupInput: auth.SetupInput{
				Username: "admin", Password: []byte("a long enough password"), VaultPassphrase: []byte("vault passphrase!")}}
			if _, _, err := users.CompleteSetup(ctx, req); !errors.Is(err, auth.ErrInvalidSetupCode) {
				t.Fatalf("setup without the printed token: %v", err)
			}
		})
	}
	for _, want := range []string{"TLS", "trusted_proxies", "--listen 127.0.0.1:<port>", "lumarack admin setup"} {
		if !strings.Contains(errSetupNeedsLoopback.Error(), want) {
			t.Errorf("message %q does not name %s", errSetupNeedsLoopback, want)
		}
	}
}

// Acceptance (T39): plain HTTP on a non-loopback address is refused before
// anything is opened, with a message naming the TLS settings.
func TestRunRefusesPlainHTTPOffLoopback(t *testing.T) {
	t.Parallel()
	for _, listen := range []string{"0.0.0.0:8443", "[::]:8443", "192.0.2.10:8443", ":8443"} {
		dir := filepath.Join(t.TempDir(), "data")
		cfg := config{listen: listen, dataDir: dir, allowedHosts: []string{"lumarack.example.com"}}
		err := run(t.Context(), cfg, slog.New(slog.DiscardHandler), &bytes.Buffer{})
		if !errors.Is(err, errNeedsTLS) {
			t.Errorf("%s: err = %v, want errNeedsTLS", listen, err)
		}
		if _, err := os.Stat(dir); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("%s: data directory created before the refusal", listen)
		}
	}
	for _, want := range []string{"tls.cert_file", "tls.key_file", "--tls-cert-file", "trusted_proxies", "--trusted-proxies"} {
		if !strings.Contains(errNeedsTLS.Error(), want) {
			t.Errorf("message %q does not name %s", errNeedsTLS, want)
		}
	}
}

// A TLS key that other users can read stops the server before it opens the
// database.
func TestRunRefusesWideTLSKey(t *testing.T) {
	t.Parallel()
	if runtime.GOOS == "windows" {
		t.Skip("file modes do not apply on Windows")
	}
	certFile, keyFile := writeCertPair(t, t.TempDir())
	if err := os.Chmod(keyFile, 0o640); err != nil { // #nosec G302 -- the test needs a readable key
		t.Fatalf("chmod: %v", err)
	}
	cfg := config{listen: "127.0.0.1:0", dataDir: t.TempDir(), tlsCertFile: certFile, tlsKeyFile: keyFile}
	err := run(t.Context(), cfg, slog.New(slog.DiscardHandler), &bytes.Buffer{})
	if err == nil || !strings.Contains(err.Error(), "chmod 600") {
		t.Fatalf("err = %v", err)
	}
}

func TestLoopbackListen(t *testing.T) {
	t.Parallel()
	for listen, want := range map[string]bool{
		"127.0.0.1:8443": true, "127.1.2.3:80": true, "[::1]:8443": true, "localhost:8443": true,
		"0.0.0.0:8443": false, "[::]:8443": false, ":8443": false, "192.0.2.1:8443": false,
		"localhost.example.com:8443": false, "nonsense": false,
	} {
		if got := loopbackListen(t.Context(), listen); got != want {
			t.Errorf("loopbackListen(%q) = %v, want %v", listen, got, want)
		}
	}
}
