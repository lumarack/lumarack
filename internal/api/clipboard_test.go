package api

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net/http"
	"strings"
	"testing"
	"testing/fstest"
)

// TestDesktopClipboard: the clipboard goes to the app's own page for one
// paste, bounded, and never into the log (T176).
func TestDesktopClipboard(t *testing.T) {
	t.Parallel()
	var text string
	var fail error
	reads := 0
	var logs bytes.Buffer
	h := newDesktopHarness(t, func(cfg *Config) {
		cfg.Logger = slog.New(slog.NewTextHandler(&logs, nil))
		cfg.DesktopClipboard = func(context.Context) (string, error) { reads++; return text, fail }
	})
	h.d.setUp = true
	paste := func(edit func(http.Header)) (int, string) {
		t.Helper()
		hdr := h.csrf(t)
		if edit != nil {
			edit(hdr)
		}
		rec := h.do(t, http.MethodPost, "/api/desktop/clipboard", "{}", hdr)
		return rec.Code, rec.Body.String()
	}
	text = "hello-clip"
	if code, got := paste(nil); code != http.StatusOK || !strings.Contains(got, "hello-clip") {
		t.Fatalf("paste: %d %s", code, got)
	}
	// Another origin, or a request without the page's CSRF token.
	if code, _ := paste(func(hd http.Header) { hd.Set("Origin", "http://127.0.0.1:4711") }); code != http.StatusForbidden {
		t.Errorf("another origin: %d", code)
	}
	if code, _ := paste(func(hd http.Header) { delete(hd, CSRFHeader) }); code != http.StatusForbidden {
		t.Errorf("no CSRF token: %d", code)
	}
	if rec := h.do(t, http.MethodGet, "/api/desktop/clipboard", "", h.csrf(t)); rec.Code == http.StatusOK {
		t.Error("GET reads the clipboard")
	}
	if reads != 1 {
		t.Fatalf("the clipboard was read %d times", reads)
	}
	text = strings.Repeat("x", maxClipboardBytes)
	if code, got := paste(nil); code != http.StatusRequestEntityTooLarge || len(got) > 200 {
		t.Errorf("too large: %d", code)
	}
	text, fail = "", ErrClipboardNotAsked
	if code, _ := paste(nil); code != http.StatusConflict {
		t.Errorf("not asked: %d", code)
	}
	fail = errors.New("held by secret.exe")
	if code, got := paste(nil); code != http.StatusBadGateway || strings.Contains(got, "secret.exe") {
		t.Errorf("failure: %d %s", code, got)
	}
	text, fail = "", nil
	for range clipboardReads {
		_, _ = paste(nil)
	}
	n := reads
	if code, _ := paste(nil); code != http.StatusTooManyRequests || reads != n {
		t.Errorf("no limit: %d", code)
	}
	if log := logs.String(); strings.Contains(log, "hello-clip") || strings.Contains(log, "secret.exe") {
		t.Fatalf("the log holds the clipboard: %s", log)
	}
}

// The server, and a desktop without a reader, have no such route.
func TestClipboardIsDesktopOnly(t *testing.T) {
	t.Parallel()
	cfg := testConfig(fstest.MapFS{})
	cfg.DesktopClipboard = func(context.Context) (string, error) { return "", nil }
	for _, rt := range NewServer(cfg).apiRoutes {
		if strings.HasSuffix(rt.pattern, "/api/desktop/clipboard") {
			t.Fatal("the server serves the clipboard route")
		}
	}
}
