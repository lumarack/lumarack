package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/http"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// lockedBuffer is the server's console, read while the server runs.
type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

// The server ships with two-factor enrolment on (T1.8b): the running
// server offers it to a new account and starts an enrolment.
func TestRunOffersTOTPEnrolment(t *testing.T) {
	t.Parallel()
	addr := freePort(t)
	cfg, err := parseConfig([]string{"--listen", addr, "--data-dir", filepath.Join(t.TempDir(), "data")},
		func(string) (string, bool) { return "", false }, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	console := &lockedBuffer{}
	done := make(chan error, 1)
	go func() { done <- run(ctx, cfg, slog.New(slog.DiscardHandler), console) }()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("run: %v", err)
		}
	})
	waitListening(t, addr, done)

	var session, csrf string
	call := func(method, path, body string) (int, map[string]any) {
		t.Helper()
		req, err := http.NewRequestWithContext(t.Context(), method, "http://"+addr+path, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Origin", "http://"+addr)
		if session != "" {
			req.Header.Set("Cookie", session)
			req.Header.Set("X-CSRF-Token", csrf)
		}
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = res.Body.Close() }()
		for _, c := range res.Cookies() {
			session = c.Name + "=" + c.Value
		}
		var out map[string]any
		_ = json.NewDecoder(res.Body).Decode(&out)
		return res.StatusCode, out
	}

	token, _ := bannerToken(t, console.String())
	const password = "a long enough password"
	code, out := call(http.MethodPost, "/api/setup",
		`{"token":"`+token+`","username":"admin","password":"`+password+`","vaultPassphrase":"vault passphrase!"}`)
	if code != http.StatusOK && code != http.StatusCreated {
		t.Fatalf("setup: %d %v", code, out)
	}
	csrf, _ = out["csrfToken"].(string)

	code, out = call(http.MethodGet, "/api/totp", "")
	if code != http.StatusOK || out["available"] != true || out["enabled"] != false {
		t.Fatalf("status: %d %v", code, out)
	}
	code, out = call(http.MethodPost, "/api/totp/enrol", `{"password":"`+password+`"}`)
	if secret, _ := out["secret"].(string); code != http.StatusOK || secret == "" {
		t.Fatalf("enrol: %d", code)
	}
}

func waitListening(t *testing.T, addr string, done chan error) {
	t.Helper()
	for end := time.Now().Add(time.Minute); ; time.Sleep(20 * time.Millisecond) {
		select {
		case err := <-done:
			done <- err
			t.Fatalf("server stopped: %v", err)
		default:
		}
		var d net.Dialer
		if c, err := d.DialContext(t.Context(), "tcp", addr); err == nil {
			_ = c.Close()
			return
		}
		if time.Now().After(end) {
			t.Fatal("server did not start listening")
		}
	}
}
