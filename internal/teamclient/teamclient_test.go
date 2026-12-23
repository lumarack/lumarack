package teamclient

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/lumarack/lumarack/internal/core/audit"
)

type events struct {
	mu  sync.Mutex
	got []audit.Event
}

func (e *events) Append(_ context.Context, ev audit.Event) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.got = append(e.got, ev)
	return nil
}

// server is a team server as far as signing in goes.
type server struct {
	*httptest.Server
	mu   sync.Mutex
	api  int
	seen []string // Cookie headers of authenticated calls
	gone bool     // the session no longer counts
	// hold, when set, keeps the second step's answer back.
	hold, holding chan struct{}
	logouts       int
}

func newServer(t *testing.T) *server {
	t.Helper()
	s := &server{api: APILevel}
	answer := func(w http.ResponseWriter, v any) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(v)
	}
	session := func(w http.ResponseWriter) {
		http.SetCookie(w, &http.Cookie{Name: sessionCookie, Value: "tok", Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
		answer(w, map[string]any{"user": map[string]any{"username": "ada"}, "csrfToken": "csrf"})
	}
	s.Server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		hold, holding := s.hold, s.holding
		s.mu.Unlock()
		if r.URL.Path == "/api/login/totp" && hold != nil {
			holding <- struct{}{}
			<-hold
		}
		if r.URL.Path == "/api/slow" {
			w.WriteHeader(http.StatusOK)
			_ = http.NewResponseController(w).Flush()
			<-r.Context().Done()
			return
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		var body map[string]string
		if r.Method == http.MethodPost {
			_ = json.NewDecoder(r.Body).Decode(&body)
		}
		switch r.URL.Path {
		case "/api/client-info":
			answer(w, map[string]any{"product": "lumarack", "api": s.api})
		case "/api/login":
			if body["password"] != "right" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			http.SetCookie(w, &http.Cookie{Name: totpCookie, Value: "pending", Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
			answer(w, map[string]any{})
		case "/api/login/directory":
			// What a directory that gives no answer looks like.
			if body["password"] != "theirs" {
				w.WriteHeader(http.StatusBadGateway)
				return
			}
			session(w)
		case "/api/login/totp":
			if body["code"] != "123456" || !strings.Contains(r.Header.Get("Cookie"), "pending") {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			session(w)
		case "/api/desktop-grant/redeem":
			if body["code"] != "the-code" || len(body["verifier"]) < 43 {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			session(w)
		case "/api/logout":
			s.logouts++
		case "/api/redirect":
			http.Redirect(w, r, "https://elsewhere.invalid/", http.StatusFound)
		default:
			s.seen = append(s.seen, r.Header.Get("Cookie"))
			if s.gone {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			answer(w, map[string]any{})
		}
	}))
	t.Cleanup(s.Close)
	return s
}

func newService(t *testing.T, dir string, open func(string) error) *Service {
	t.Helper()
	s, err := New(Config{Dir: dir, Audit: &events{}, OpenURL: open,
		Listen: func(ctx context.Context) (net.Listener, error) {
			return (&net.ListenConfig{}).Listen(ctx, "tcp4", "127.0.0.1:0")
		}})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func add(t *testing.T, s *Service, v *server) Server {
	t.Helper()
	_, err := s.Add(t.Context(), "u", "Office", v.URL, "")
	var cert *CertificateError
	if !errors.As(err, &cert) || !errors.Is(err, ErrCertificate) {
		t.Fatalf("an unknown certificate: %v", err)
	}
	got, err := s.Add(t.Context(), "u", "Office", v.URL, cert.Fingerprint)
	if err != nil {
		t.Fatal(err)
	}
	return got
}

func TestOrigin(t *testing.T) {
	t.Parallel()
	for raw, want := range map[string]string{
		"https://Team.Example":                   "https://team.example",
		"https://team.example:443/":              "https://team.example",
		"https://team.example:8443":              "https://team.example:8443",
		"https://[2001:db8::1]:8443":             "https://[2001:db8::1]:8443",
		"http://team.example":                    "",
		"https://user@team.example":              "",
		"https://team.example/path":              "",
		"https://team.example?x=1":               "",
		"https://team.example#x":                 "",
		"https://team.example:0":                 "",
		"https://team.example:70000":             "",
		"https://tea m.example":                  "",
		"https://xn--bcher-kva.example":          "https://xn--bcher-kva.example",
		"https://b\u00fccher.example":            "",
		"file:///c:/x":                           "",
		"//team.example":                         "",
		"team.example":                           "",
		"https://" + strings.Repeat("a", maxURL): "",
	} {
		got, err := Origin(raw)
		if got != want || (err == nil) != (want != "") {
			t.Errorf("%q: %q %v, want %q", raw, got, err, want)
		}
	}
}

func FuzzOrigin(f *testing.F) {
	f.Add("https://team.example:8443")
	f.Fuzz(func(t *testing.T, raw string) {
		got, err := Origin(raw)
		if err != nil {
			return
		}
		u, perr := url.Parse(got)
		again, aerr := Origin(got)
		if perr != nil || u.Scheme != "https" || u.Path != "" || u.RawQuery != "" || u.User != nil || aerr != nil || again != got {
			t.Fatalf("%q became %q (%v %v)", raw, got, perr, aerr)
		}
	})
}

func TestSignInWithCodeAndSignOut(t *testing.T) {
	t.Parallel()
	v := newServer(t)
	dir := t.TempDir()
	s := newService(t, dir, nil)
	got := add(t, s, v)
	if res, err := s.Do(t.Context(), got.ID, Request{Method: http.MethodGet, Path: "/api/x"}); !errors.Is(err, ErrSignedOut) {
		if res != nil {
			_ = res.Body.Close()
		}
		t.Fatalf("before signing in: %v", err)
	}
	if _, err := s.SignIn(t.Context(), "u", got.ID, "ada", []byte("wrong"), false); !errors.Is(err, ErrRefused) {
		t.Fatalf("wrong password: %v", err)
	}
	second, err := s.SignIn(t.Context(), "u", got.ID, "ada", []byte("right"), false)
	if err != nil || !second {
		t.Fatalf("sign in: %v %v", second, err)
	}
	if err := s.SecondStep(t.Context(), "u", got.ID, "123456"); err != nil {
		t.Fatal(err)
	}
	res, err := s.Do(t.Context(), got.ID, Request{Method: http.MethodGet, Path: "/api/x"})
	if err != nil {
		t.Fatal(err)
	}
	_ = res.Body.Close()
	// No redirect is followed.
	res, err = s.Do(t.Context(), got.ID, Request{Method: http.MethodGet, Path: "/api/redirect"})
	if err != nil || res.StatusCode != http.StatusFound {
		t.Fatalf("redirect: %v", err)
	}
	_ = res.Body.Close()
	// Nothing of the session reaches the disk.
	b, err := os.ReadFile(filepath.Join(dir, fileName)) // #nosec G304 -- the test's own file
	if err != nil || strings.Contains(string(b), "tok") || strings.Contains(string(b), "csrf") {
		t.Fatalf("file: %s %v", b, err)
	}
	if list := newService(t, dir, nil).List(); len(list) != 1 || list[0].User != "" || list[0].Pin != got.Pin {
		t.Fatalf("after a restart: %+v", list)
	}

	s.CloseAll()
	if res, err := s.Do(t.Context(), got.ID, Request{Method: http.MethodGet, Path: "/api/x"}); !errors.Is(err, ErrSignedOut) {
		if res != nil {
			_ = res.Body.Close()
		}
		t.Fatalf("after closing: %v", err)
	}
}

func TestSignInWithTheDirectory(t *testing.T) {
	t.Parallel()
	v := newServer(t)
	s := newService(t, t.TempDir(), nil)
	got := add(t, s, v)
	if _, err := s.SignIn(t.Context(), "u", got.ID, "ada", []byte("right"), true); !errors.Is(err, ErrDirectory) {
		t.Fatalf("no answer: %v", err)
	}
	if second, err := s.SignIn(t.Context(), "u", got.ID, "ada", []byte("theirs"), true); err != nil || second {
		t.Fatalf("sign in: %v %v", second, err)
	}
}

func TestSessionEndedByTheServer(t *testing.T) {
	t.Parallel()
	v := newServer(t)
	s := newService(t, t.TempDir(), nil)
	got := add(t, s, v)
	if _, err := s.SignIn(t.Context(), "u", got.ID, "ada", []byte("right"), false); err != nil {
		t.Fatal(err)
	}
	if err := s.SecondStep(t.Context(), "u", got.ID, "123456"); err != nil {
		t.Fatal(err)
	}
	v.mu.Lock()
	v.gone = true
	v.mu.Unlock()
	res, err := s.Do(t.Context(), got.ID, Request{Method: http.MethodGet, Path: "/api/x"})
	if err != nil {
		t.Fatal(err)
	}
	_ = res.Body.Close()
	if s.List()[0].User != "" {
		t.Error("still signed in")
	}
}

// The browser comes back to the loopback listener; only the right state
// counts, and the code is redeemed with the verifier.
func TestSignInWithBrowser(t *testing.T) {
	t.Parallel()
	v := newServer(t)
	opened := make(chan string, 1)
	s := newService(t, t.TempDir(), func(u string) error { opened <- u; return nil })
	got := add(t, s, v)
	if err := s.SignInWithBrowser(t.Context(), "u", got.ID); err != nil {
		t.Fatal(err)
	}
	u, err := url.Parse(<-opened)
	if err != nil || u.Path != "/desktop-signin" || u.Scheme != "https" {
		t.Fatalf("opened %v %v", u, err)
	}
	q := u.Query()
	back := func(state string) int {
		t.Helper()
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet,
			"http://127.0.0.1:"+q.Get("port")+"/callback?"+url.Values{"code": {"the-code"}, "state": {state}}.Encode(), nil)
		if err != nil {
			t.Fatal(err)
		}
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, res.Body)
		_ = res.Body.Close()
		return res.StatusCode
	}
	if code := back("another"); code != http.StatusNotFound {
		t.Fatalf("a wrong state: %d", code)
	}
	if code := back(q.Get("state")); code != http.StatusOK {
		t.Fatalf("callback: %d", code)
	}
	for end := time.Now().Add(10 * time.Second); s.List()[0].User != "ada"; {
		if time.Now().After(end) {
			t.Fatalf("not signed in: %+v", s.List())
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestAddRefusals(t *testing.T) {
	t.Parallel()
	v := newServer(t)
	s := newService(t, t.TempDir(), nil)
	got := add(t, s, v)
	if _, err := s.Add(t.Context(), "u", "Again", v.URL, got.Pin); !errors.Is(err, ErrDuplicate) {
		t.Errorf("duplicate: %v", err)
	}
	other := newServer(t)
	if _, err := s.Add(t.Context(), "u", "Bad\u202ename", other.URL, ""); !errors.Is(err, ErrName) {
		t.Errorf("name: %v", err)
	}
	// Another key than the one confirmed.
	if _, err := s.Add(t.Context(), "u", "Other", other.URL, "SHA256:"+strings.Repeat("A", 43)); err == nil {
		t.Error("a wrong pin was accepted")
	}
	for level, want := range map[int]error{APILevel - 1: ErrServerTooOld, APILevel + 1: ErrServerTooNew} {
		other.mu.Lock()
		other.api = level
		other.mu.Unlock()
		_, err := s.Add(t.Context(), "u", "Old", other.URL, "")
		var cert *CertificateError
		if !errors.As(err, &cert) {
			t.Fatal(err)
		}
		if _, err := s.Add(t.Context(), "u", "Old", other.URL, cert.Fingerprint); !errors.Is(err, want) {
			t.Errorf("level %d: %v", level, err)
		}
	}
	if err := s.Remove(t.Context(), "u", got.ID); err != nil || len(s.List()) != 0 {
		t.Errorf("remove: %v", err)
	}
}

// Lock is final: a sign-in answered after it starts no session, and ends the
// one the server made; what is under way ends (T143).
func TestLockEndsWorkInFlight(t *testing.T) {
	t.Parallel()
	v := newServer(t)
	s := newService(t, t.TempDir(), nil)
	got := add(t, s, v)
	second := func() {
		t.Helper()
		if _, err := s.SignIn(t.Context(), "u", got.ID, "ada", []byte("right"), false); err != nil {
			t.Fatal(err)
		}
	}
	// Held between the password and the answer.
	second()
	v.mu.Lock()
	v.hold = make(chan struct{})
	v.holding = make(chan struct{}, 1)
	hold, holding := v.hold, v.holding
	v.mu.Unlock()
	done := make(chan error, 1)
	go func() { done <- s.SecondStep(t.Context(), "u", got.ID, "123456") }()
	<-holding
	s.CloseAll()
	close(hold)
	if err := <-done; !errors.Is(err, ErrSignedOut) {
		t.Fatalf("a sign-in answered after Lock: %v", err)
	}
	if s.List()[0].User != "" {
		t.Fatal("signed in on a locked app")
	}
	v.mu.Lock()
	logouts := v.logouts
	v.mu.Unlock()
	if logouts != 1 {
		t.Errorf("%d sessions ended on the server", logouts)
	}

	// A download under way.
	second()
	if err := s.SecondStep(t.Context(), "u", got.ID, "123456"); err != nil {
		t.Fatal(err)
	}
	res, err := s.Do(t.Context(), got.ID, Request{Method: http.MethodGet, Path: "/api/slow"})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = res.Body.Close() }()
	read := make(chan error, 1)
	go func() {
		_, err := io.ReadAll(res.Body)
		read <- err
	}()
	s.CloseAll()
	select {
	case err := <-read:
		if err == nil {
			t.Error("the download ended as if whole")
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the download went on")
	}
}
