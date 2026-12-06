package desktopapp

import (
	"bytes"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"testing/fstest"

	"github.com/lumarack/lumarack/internal/api"
	"github.com/lumarack/lumarack/internal/desktop"
)

type memKeychain struct {
	mu    sync.Mutex
	items map[string][]byte
}

func (k *memKeychain) Available() bool { return true }

func (k *memKeychain) Get(target string) ([]byte, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	v, ok := k.items[target]
	if !ok {
		return nil, desktop.ErrNoKey
	}
	return bytes.Clone(v), nil
}

func (k *memKeychain) Set(target string, secret []byte) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.items[target] = bytes.Clone(secret)
	return nil
}

func (k *memKeychain) Delete(target string) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	delete(k.items, target)
	return nil
}

func open(t *testing.T, dir string, k desktop.Keychain, log io.Writer) *App {
	t.Helper()
	app, err := Open(t.Context(), Options{DataDir: dir, Keychain: k, RedfishInterval: -1,
		UI:     fstest.MapFS{"index.html": {Data: []byte("<!doctype html><title>Lumarack</title>")}},
		Logger: slog.New(slog.NewTextHandler(log, nil))})
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	t.Cleanup(app.Close)
	return app
}

func call(t *testing.T, h http.Handler, method, path, body string, header http.Header) *httptest.ResponseRecorder {
	t.Helper()
	var r io.Reader
	if body != "" {
		r = strings.NewReader(body)
	}
	req := httptest.NewRequestWithContext(t.Context(), method, "http://"+api.DesktopHost+path, r)
	if method != http.MethodGet {
		req.Header.Set("Origin", "http://"+api.DesktopHost)
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	for k, vs := range header {
		for _, v := range vs {
			req.Header.Add(k, v)
		}
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func vaultState(t *testing.T, h http.Handler) string {
	t.Helper()
	rec := call(t, h, http.MethodGet, "/api/desktop", "", nil)
	var st struct {
		SetupRequired   bool   `json:"setupRequired"`
		KeychainEnabled bool   `json:"keychainEnabled"`
		Vault           string `json:"vault"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &st); err != nil {
		t.Fatalf("status %d %s: %v", rec.Code, rec.Body, err)
	}
	return st.Vault
}

// TestDesktopEndToEnd runs setup with the keychain, then a second launch
// that unlocks from it, through the assembled handler. It runs Argon2id
// at the default cost.
func TestDesktopEndToEnd(t *testing.T) {
	if testing.Short() {
		t.Skip("runs Argon2id at the default cost")
	}
	t.Parallel()
	dir, err := desktop.PrepareDataDir(filepath.Join(t.TempDir(), "Lumarack"))
	if err != nil {
		t.Fatal(err)
	}
	k := &memKeychain{items: map[string][]byte{}}
	var log bytes.Buffer
	const passphrase = "correct horse battery staple"

	app := open(t, dir, k, &log)
	h := app.Handler()
	rec := call(t, h, http.MethodGet, "/api/desktop", "", nil)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"setupRequired":true`) {
		t.Fatalf("status before setup: %d %s", rec.Code, rec.Body)
	}
	if rec := call(t, h, http.MethodGet, "/api/session", "", nil); rec.Code != http.StatusUnauthorized {
		t.Fatalf("session before setup: %d", rec.Code)
	}
	rec = call(t, h, http.MethodPost, "/api/desktop/setup", `{"passphrase":"`+passphrase+`","keychain":true}`, nil)
	if rec.Code != http.StatusCreated {
		t.Fatalf("setup: %d %s", rec.Code, rec.Body)
	}
	rec = call(t, h, http.MethodGet, "/api/session", "", nil)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"username":"local"`) {
		t.Fatalf("session after setup: %d %s", rec.Code, rec.Body)
	}
	if len(rec.Header().Values("Set-Cookie")) != 0 {
		t.Fatal("a cookie reached the WebView")
	}
	var sess struct {
		CSRF string `json:"csrfToken"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &sess)
	if sess.CSRF == "" {
		t.Fatalf("no CSRF token in %s", rec.Body)
	}
	csrf := http.Header{api.CSRFHeader: {sess.CSRF}}

	// The local user can create a workspace and lock.
	if rec := call(t, h, http.MethodPost, "/api/admin/workspaces", `{"name":"Home lab"}`, csrf); rec.Code != http.StatusCreated {
		t.Fatalf("create workspace: %d %s", rec.Code, rec.Body)
	}
	// The update notice is wired (T8.D6): not asked yet, and a build
	// without a release version does not check.
	rec = call(t, h, http.MethodGet, "/api/update", "", nil)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"supported":false,"asked":false`) {
		t.Fatalf("update status: %d %s", rec.Code, rec.Body)
	}
	rec = call(t, h, http.MethodPut, "/api/update", `{"enabled":false,"prereleases":false}`, csrf)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"asked":true`) {
		t.Fatalf("update answer: %d %s", rec.Code, rec.Body)
	}
	if rec := call(t, h, http.MethodPost, "/api/update/open", "{}", csrf); rec.Code != http.StatusConflict {
		t.Fatalf("open without an update: %d %s", rec.Code, rec.Body)
	}
	if rec := call(t, h, http.MethodPost, "/api/desktop/lock", "{}", csrf); rec.Code != http.StatusNoContent {
		t.Fatalf("lock: %d %s", rec.Code, rec.Body)
	}
	if got := vaultState(t, h); got != "sealed" {
		t.Fatalf("after lock: %s", got)
	}
	app.Close()
	app.Close()

	// The next launch unlocks from the keychain.
	app = open(t, dir, k, &log)
	h = app.Handler()
	if got := vaultState(t, h); got != "unsealed" {
		t.Fatalf("second launch: %s\nlog:\n%s", got, log.String())
	}
	if strings.Contains(log.String(), passphrase) {
		t.Fatal("the log holds the passphrase")
	}
	if !strings.Contains(log.String(), "audit chain head") {
		t.Fatalf("no audit head in the log:\n%s", log.String())
	}
	// The data directory holds no copy of the key.
	key := k.items[desktop.KeychainTarget(dir)]
	if len(key) != 32 {
		t.Fatalf("keychain holds %d bytes", len(key))
	}
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		b, _ := os.ReadFile(filepath.Join(dir, e.Name())) // #nosec G304 -- test temp dir
		if bytes.Contains(b, key) || bytes.Contains(b, []byte(passphrase)) {
			t.Fatalf("%s holds the key or the passphrase", e.Name())
		}
	}
}

func TestOpenLogRotates(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	path := filepath.Join(dir, LogFileName)
	if err := os.WriteFile(path, bytes.Repeat([]byte("x"), maxLogBytes+1), 0o600); err != nil {
		t.Fatal(err)
	}
	f, err := OpenLog(dir)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = f.WriteString("fresh\n")
	_ = f.Close()
	if b, _ := os.ReadFile(path); string(b) != "fresh\n" { // #nosec G304 -- test temp dir
		t.Fatalf("log = %q", b)
	}
	if fi, err := os.Stat(path + ".1"); err != nil || fi.Size() != maxLogBytes+1 {
		t.Fatalf("rotated copy: %v", err)
	}
	// A small log is appended to.
	f, _ = OpenLog(dir)
	_, _ = f.WriteString("more\n")
	_ = f.Close()
	if b, _ := os.ReadFile(path); string(b) != "fresh\nmore\n" { // #nosec G304 -- test temp dir
		t.Fatalf("log = %q", b)
	}
}
