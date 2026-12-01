package main

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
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

// Acceptance: a non-loopback listen on an empty data directory exits with
// the setup message before serving anything.
func TestRunRefusesNetworkListenBeforeSetup(t *testing.T) {
	t.Parallel()
	for _, listen := range []string{"0.0.0.0:0", "[::]:0", "192.0.2.10:8443", "lumarack.example.com:8443"} {
		cfg := config{listen: listen, dataDir: t.TempDir(), allowedHosts: []string{"lumarack.example.com"}}
		var console bytes.Buffer
		err := run(t.Context(), cfg, slog.New(slog.NewTextHandler(&bytes.Buffer{}, nil)), &console)
		if !errors.Is(err, errSetupNeedsLoopback) {
			t.Errorf("%s: err = %v, want errSetupNeedsLoopback", listen, err)
		}
		if console.Len() != 0 {
			t.Errorf("%s: token printed although the server refused to start", listen)
		}
	}
	if !strings.Contains(errSetupNeedsLoopback.Error(), "--listen 127.0.0.1:<port>") ||
		!strings.Contains(errSetupNeedsLoopback.Error(), "lumarack admin setup") {
		t.Errorf("message = %q", errSetupNeedsLoopback)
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
