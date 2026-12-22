package vmedia

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/lumarack/lumarack/internal/core/audit"
	"github.com/lumarack/lumarack/internal/store"
	"github.com/lumarack/lumarack/internal/store/storetest"
)

const (
	testWS   = "ws-a"
	testEP   = "ep-1"
	testUser = "u-1"
	bmcAddr  = "10.0.0.7"
	bmcPeer  = "10.0.0.7:40000"
	stranger = "10.0.0.99:40000"
)

// fakeEndpoints is inventory's BMCEndpointAddress.
type fakeEndpoints struct {
	mu    sync.Mutex
	addrs map[string]string // workspace/endpoint -> address
}

func (f *fakeEndpoints) BMCEndpointAddress(_ context.Context, ws, ep string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	a, ok := f.addrs[ws+"/"+ep]
	if !ok {
		return "", ErrEndpointGone
	}
	return a, nil
}

func (f *fakeEndpoints) set(ws, ep, addr string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if addr == "" {
		delete(f.addrs, ws+"/"+ep)
		return
	}
	f.addrs[ws+"/"+ep] = addr
}

// syncBuffer is a log sink safe for concurrent writes.
type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

type env struct {
	db   *store.DB
	dir  string
	eps  *fakeEndpoints
	logs *syncBuffer
	mu   sync.Mutex
	now  time.Time
	svc  *Service
}

// imageTime is the modification time of test images.
var imageTime = time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)

func newEnv(t *testing.T) *env {
	t.Helper()
	db, err := store.Open(t.Context(), storetest.Seeded(t, filepath.Join(t.TempDir(), "test.db")))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.Migrate(t.Context()); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(t.Context(), `INSERT INTO workspaces (id, name) VALUES ('ws-a', 'A'), ('ws-b', 'B')`); err != nil {
		t.Fatal(err)
	}
	e := &env{db: db, dir: t.TempDir(), eps: &fakeEndpoints{addrs: map[string]string{testWS + "/" + testEP: bmcAddr}},
		logs: &syncBuffer{}, now: time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)}
	e.svc = e.open(t)
	return e
}

// open starts a service on the environment's database, as a restart does.
func (e *env) open(t *testing.T) *Service {
	t.Helper()
	svc, err := New(t.Context(), Config{DB: e.db.DB, Audit: audit.New(e.db.DB), Endpoints: e.eps, Dirs: []string{e.dir},
		Scheme: "https", PublicHost: "vm.example.test", Port: 8444,
		Resolve: func(_ context.Context, host string) ([]netip.Addr, error) {
			switch host {
			case "bmc.example.test":
				return []netip.Addr{netip.MustParseAddr(bmcAddr)}, nil
			case "loop.example.test":
				return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
			}
			return nil, errors.New("no such host")
		},
		Logger: slog.New(slog.NewTextHandler(e.logs, &slog.HandlerOptions{Level: slog.LevelDebug})),
		Now:    e.clock})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(svc.Close)
	return svc
}

func (e *env) clock() time.Time {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.now
}

func (e *env) advance(d time.Duration) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.now = e.now.Add(d)
}

// image writes an image file into the library.
func (e *env) image(t *testing.T, name string, data []byte) string {
	t.Helper()
	p := filepath.Join(e.dir, name)
	if err := os.WriteFile(p, data, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(p, imageTime, imageTime); err != nil {
		t.Fatal(err)
	}
	return p
}

// issue issues a token for name to the test endpoint and returns its URL
// path and the issued token.
func (e *env) issue(t *testing.T, name string) (string, Issued) {
	t.Helper()
	iss, err := e.svc.Issue(t.Context(), IssueRequest{UserID: testUser, WorkspaceID: testWS, EndpointID: testEP,
		Image: name})
	if err != nil {
		t.Fatalf("issue: %v", err)
	}
	u := iss.URL.Reveal()
	prefix := "https://vm.example.test:8444"
	if !strings.HasPrefix(u, prefix+"/vm/") {
		t.Fatalf("URL shape: %q", u)
	}
	return strings.TrimPrefix(u, prefix), iss
}

// do sends one request to the handler from peer.
func (e *env) do(method, path, peer string, header http.Header) *httptest.ResponseRecorder {
	r := httptest.NewRequestWithContext(context.Background(), method, "http://vm.example.test:8444/", nil)
	r.URL.Path, r.URL.RawPath, r.RequestURI = path, "", path
	r.RemoteAddr = peer
	for k, v := range header {
		r.Header[k] = v
	}
	w := httptest.NewRecorder()
	e.svc.Handler().ServeHTTP(w, r)
	return w
}

// exec runs a statement on the environment's database.
func (e *env) exec(t *testing.T, q string) {
	t.Helper()
	if _, err := e.db.ExecContext(t.Context(), q); err != nil {
		t.Fatal(err)
	}
}

// rows counts the token rows with id.
func (e *env) rows(t *testing.T, id string) int {
	t.Helper()
	var n int
	if err := e.db.QueryRowContext(t.Context(), `SELECT count(*) FROM vmedia_tokens WHERE id = ?`, id).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// events returns the audit events of action, as details JSON strings.
func (e *env) events(t *testing.T, action string) []string {
	t.Helper()
	rows, err := e.db.QueryContext(t.Context(), `SELECT details FROM audit_events WHERE action = ? ORDER BY seq`, action)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	var out []string
	for rows.Next() {
		var d string
		if err := rows.Scan(&d); err != nil {
			t.Fatal(err)
		}
		out = append(out, d)
	}
	return out
}

// allAudit returns every audit row as text.
func (e *env) allAudit(t *testing.T) string {
	t.Helper()
	rows, err := e.db.QueryContext(t.Context(), `SELECT target || ' ' || action || ' ' || details FROM audit_events`)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	var b strings.Builder
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			t.Fatal(err)
		}
		b.WriteString(s + "\n")
	}
	return b.String()
}

// waitHash waits until the library knows name's SHA-256.
func (e *env) waitHash(t *testing.T, name string) Image {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		list, err := e.svc.Images(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		for _, im := range list {
			if im.Name == name && (im.SHA256 != "" || im.HashFailed) {
				return im
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("no hash for %s", name)
	return Image{}
}
