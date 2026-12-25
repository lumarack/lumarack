package notify

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/lumarack/lumarack/internal/core/vault/vaulttest"

	"github.com/lumarack/lumarack/internal/core/audit"
	"github.com/lumarack/lumarack/internal/core/netguard"
	"github.com/lumarack/lumarack/internal/core/org"
	"github.com/lumarack/lumarack/internal/core/rbac"
	"github.com/lumarack/lumarack/internal/core/vault"
	"github.com/lumarack/lumarack/internal/store"
)

type authz struct{ err error }

func (a *authz) Authorize(context.Context, string, rbac.Permission, string) error { return a.err }

type names map[string]string

func (n names) LookupNetIP(_ context.Context, _, host string) ([]netip.Addr, error) {
	if ip, ok := n[host]; ok {
		return []netip.Addr{netip.MustParseAddr(ip)}, nil
	}
	return nil, errors.New("no such host")
}

// wires sends every allowed dial to one listener of the test.
type wires struct {
	mu   sync.Mutex
	to   string
	seen []string
}

func (w *wires) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	w.mu.Lock()
	w.seen = append(w.seen, address)
	to := w.to
	w.mu.Unlock()
	if to == "" {
		return nil, errors.New("refused")
	}
	return (&net.Dialer{}).DialContext(ctx, network, to)
}

type env struct {
	s     *Service
	db    *store.DB
	ws    string
	authz *authz
	wires *wires
	now   time.Time
	v     *vault.Service
}

func newEnv(t *testing.T) *env {
	t.Helper()
	db, err := store.Open(t.Context(), filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.Migrate(t.Context()); err != nil {
		t.Fatal(err)
	}
	e := &env{db: db, authz: &authz{}, wires: &wires{}, now: time.Date(2026, 12, 25, 10, 0, 0, 0, time.UTC), v: vault.New(db.DB)}
	if err := e.v.Initialize(t.Context(), vault.InitOptions{Key: make([]byte, 32)}); err != nil {
		t.Fatal(err)
	}
	log := audit.New(db.DB)
	w, err := org.New(db.DB, log, e.authz).CreateWorkspace(t.Context(), "u", "Team A", "")
	if err != nil {
		t.Fatal(err)
	}
	e.ws = w.ID
	e.s = New(Config{DB: db.DB, Audit: log, Authz: e.authz, Vault: e.v, Now: func() time.Time { return e.now },
		Guard: netguard.Guard{Resolver: names{"hooks.example": "203.0.113.9", "mail.example": "203.0.113.25", "inside.example": "10.0.0.7", "self.example": "127.0.0.1"},
			Dialer: e.wires, Own: func() ([]netip.Prefix, error) { return nil, nil }, Timeout: 5 * time.Second}})
	return e
}

func (e *env) trust(c *x509.Certificate) {
	e.s.cfg.roots = x509.NewCertPool()
	e.s.cfg.roots.AddCert(c)
}

func (e *env) count(t *testing.T, q string, args ...any) (n int) {
	t.Helper()
	if err := e.db.QueryRowContext(t.Context(), q, args...).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func (e *env) enqueue(t *testing.T, fn func(tx *sql.Tx) error) {
	t.Helper()
	tx, err := e.db.BeginTx(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := fn(tx); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
}

const secretPath = "https://hooks.example/services/T0/very-secret" // #nosec G101 -- made up

// hook is a webhook server that keeps what it was sent.
func hook(t *testing.T, e *env, answer func(w http.ResponseWriter)) *[]string {
	t.Helper()
	var mu sync.Mutex
	got := &[]string{}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		*got = append(*got, r.URL.Path+" "+string(b))
		mu.Unlock()
		answer(w)
	}))
	srv.Config.ErrorLog = nil
	srv.StartTLS()
	t.Cleanup(srv.Close)
	e.wires.to = srv.Listener.Addr().String()
	e.trust(srv.Certificate())
	// The test certificate is for example.com.
	e.s.cfg.Guard.Resolver.(names)["example.com"] = "203.0.113.9"
	return got
}

func TestChannels(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := t.Context()
	good := Change{Name: "Ops", Kind: KindSlack, Enabled: true, Secret: []byte(secretPath)}
	e.authz.err = rbac.ErrForbidden
	if _, err := e.s.Save(ctx, "op", e.ws, "", good); !errors.Is(err, rbac.ErrForbidden) {
		t.Fatalf("without the right: %v", err)
	}
	if _, err := e.s.Channels(ctx, "op", e.ws); !errors.Is(err, rbac.ErrForbidden) {
		t.Fatalf("list without the right: %v", err)
	}
	e.authz.err = nil
	for name, tc := range map[string]struct {
		secret   string
		internal bool
		want     error
	}{
		"http": {"http://hooks.example/x", false, ErrInvalid}, "a login": {"https://u:p@hooks.example/x", false, ErrInvalid},
		"this server": {"https://self.example/x", true, netguard.ErrDenied}, "loopback": {"https://127.0.0.1/x", true, netguard.ErrDenied},
		"metadata": {"https://169.254.169.254/x", true, netguard.ErrDenied}, "inside": {"https://inside.example/x", false, netguard.ErrPrivate},
		"a line feed": {"https://hooks.example/x\r\nHost: y", false, ErrInvalid}, "nothing": {"", false, ErrInvalid},
	} {
		ch := good
		ch.Secret, ch.Internal = []byte(tc.secret), tc.internal
		if _, err := e.s.Save(ctx, "u", e.ws, "", ch); !errors.Is(err, tc.want) {
			t.Errorf("%s: %v, want %v", name, err, tc.want)
		}
	}
	c, err := e.s.Save(ctx, "u", e.ws, "", good)
	if err != nil || c.Server != "hooks.example" || !c.HasSecret {
		t.Fatalf("%+v, %v", c, err)
	}
	if _, err := e.s.Save(ctx, "u", e.ws, "", good); !errors.Is(err, ErrNameTaken) {
		t.Errorf("the same name: %v", err)
	}
	// The address is nowhere but in the vault.
	if n := e.count(t, `SELECT (SELECT count(*) FROM notify_channels WHERE config LIKE '%very-secret%') + (SELECT count(*) FROM audit_events WHERE details LIKE '%very-secret%')`); n != 0 {
		t.Error("the address is stored or recorded in the clear")
	}
	// Renaming keeps it; another workspace does not see it.
	rename := Change{Name: "Ops 2", Kind: KindSlack, Enabled: true}
	if c, err = e.s.Save(ctx, "u", e.ws, c.ID, rename); err != nil || !c.HasSecret || c.Server != "hooks.example" {
		t.Errorf("rename: %+v, %v", c, err)
	}
	if err := e.s.Delete(ctx, "u", "another", c.ID); !errors.Is(err, ErrNotFound) {
		t.Errorf("from another workspace: %v", err)
	}

	mail := Change{Name: "Mail", Kind: KindEmail, Enabled: true, Secret: []byte("mail-password"),
		Mail: Mail{Host: "mail.example", Port: 587, Username: "u", From: "lumarack@example.com", To: []string{"ops@example.com"}}}
	for name, change := range map[string]func(*Change){
		"a header in the sender":    func(c *Change) { c.Mail.From = "a@example.com\r\nBcc: x@example.com" },
		"a header in the recipient": func(c *Change) { c.Mail.To = []string{"a@example.com\nBcc: b@example.com"} },
		"no recipient":              func(c *Change) { c.Mail.To = nil },
		"a login without password":  func(c *Change) { c.Secret = nil },
		"a port in the host":        func(c *Change) { c.Mail.Host = "mail.example:25" },
	} {
		ch := mail
		change(&ch)
		if _, err := e.s.Save(ctx, "u", e.ws, "", ch); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
	m, err := e.s.Save(ctx, "u", e.ws, "", mail)
	if err != nil {
		t.Fatal(err)
	}
	vaulttest.Owns(t, e.db.DB, e.v, StoredSecrets, 2)
	// The password does not follow to another server.
	moved := mail
	moved.Secret, moved.Mail.Host = nil, "hooks.example"
	if _, err := e.s.Save(ctx, "u", e.ws, m.ID, moved); !errors.Is(err, ErrNeedsKey) {
		t.Errorf("another server with the old password: %v", err)
	}
	if err := e.s.Delete(ctx, "u", e.ws, m.ID); err != nil || e.count(t, `SELECT count(*) FROM secrets`) != 1 {
		t.Errorf("delete: %v", err)
	}
}

func TestWebhooks(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := t.Context()
	status := http.StatusOK
	got := hook(t, e, func(w http.ResponseWriter) {
		w.Header().Set("Location", "https://example.com/elsewhere")
		w.WriteHeader(status)
	})
	bad := Item{Event: EventProblem, Host: "web<!channel>\u202e*01*", Env: "prod", What: "disk /var is 97 % full\n<https://evil|click>", At: e.now}
	for _, k := range []Kind{KindSlack, KindTeams, KindWebhook} {
		c, err := e.s.Save(ctx, "u", e.ws, "", Change{Name: string(k), Kind: k, Enabled: true, Secret: []byte("https://example.com/hook")})
		if err != nil {
			t.Fatal(err)
		}
		*got = nil
		if err := e.s.send(ctx, e.ws, c, "Team A", []Item{bad}); err != nil {
			t.Fatalf("%s: %v", k, err)
		}
		text := (*got)[0]
		if !json.Valid([]byte(strings.TrimPrefix(text, "/hook "))) || strings.Contains(text, "\u202e") || strings.Contains(text, `\u202e`) || strings.Contains(text, `full\n`) {
			t.Errorf("%s: %s", k, text)
		}
		if k == KindSlack && (strings.Contains(text, "<!channel>") || strings.Contains(text, `\u003c!channel`) || strings.Contains(text, "*01*")) {
			t.Errorf("Slack would read marks: %s", text)
		}
		if k == KindTeams && !strings.Contains(text, `"TextRun"`) {
			t.Errorf("Teams: %s", text)
		}
	}
	// A redirect is not followed, and a refusal says no word of the server's.
	c, _ := one(ctx, e.db.DB, e.ws, func() string { l, _ := e.s.Channels(ctx, "u", e.ws); return l[0].ID }())
	*got = nil
	status = http.StatusTemporaryRedirect
	if err := e.s.Test(ctx, "u", e.ws, c.ID); !errors.Is(err, errRedirect) || len(*got) != 1 {
		t.Errorf("redirect: %v, %d requests", err, len(*got))
	}
	status = http.StatusForbidden
	if err := e.s.Test(ctx, "u", e.ws, c.ID); !errors.Is(err, errRefused) {
		t.Errorf("refused: %v", err)
	}
	// An unknown certificate: nothing is sent, and the error hides the address.
	e.s.cfg.roots = x509.NewCertPool()
	*got = nil
	if err := e.s.Test(ctx, "u", e.ws, c.ID); !errors.Is(err, errTLS) || strings.Contains(err.Error(), "hook") || len(*got) != 0 {
		t.Errorf("unknown certificate: %v", err)
	}
	// The name now points inside: refused at the time of sending.
	e.s.cfg.Guard.Resolver.(names)["example.com"] = "192.168.0.10"
	if err := e.s.Test(ctx, "u", e.ws, c.ID); !errors.Is(err, netguard.ErrPrivate) {
		t.Errorf("a name that moved inside: %v", err)
	}
	if err := e.s.Test(ctx, "u", e.ws, c.ID); errors.Is(err, ErrLimited) {
		t.Error("limited too early")
	}
	if err := e.s.Test(ctx, "u", e.ws, c.ID); !errors.Is(err, ErrLimited) {
		t.Errorf("a sixth test in a minute: %v", err)
	}
}

// TestOutbox: messages of one moment leave together, a failed one is tried
// again a bounded number of times, and quiet hours swallow what came and went.
func TestOutbox(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := t.Context()
	status := http.StatusOK
	got := hook(t, e, func(w http.ResponseWriter) { w.WriteHeader(status) })
	if _, err := e.s.Save(ctx, "u", e.ws, "", Change{Name: "hook", Kind: KindWebhook, Enabled: true, Secret: []byte("https://example.com/hook")}); err != nil {
		t.Fatal(err)
	}
	put := func(host string, until time.Time) {
		e.enqueue(t, func(tx *sql.Tx) error {
			return e.s.EnqueueTx(ctx, tx, e.ws, Item{Event: EventProblem, Host: host, What: "x", At: e.now}, "p-"+host, until)
		})
	}
	end := func(host string) {
		e.enqueue(t, func(tx *sql.Tx) error {
			return e.s.EnqueueEndTx(ctx, tx, e.ws, Item{Event: EventResolved, Host: host, What: "x", At: e.now}, "p-"+host, time.Time{})
		})
	}
	put("a", time.Time{})
	put("b", time.Time{})
	e.s.Flush(ctx)
	if len(*got) != 0 {
		t.Fatal("sent before others could join")
	}
	e.now = e.now.Add(time.Minute)
	e.s.Flush(ctx)
	e.s.Flush(ctx)
	if len(*got) != 1 || !strings.Contains((*got)[0], `"host":"a"`) || !strings.Contains((*got)[0], `"host":"b"`) {
		t.Fatalf("got %v", *got)
	}
	// In quiet hours: over before they ended, so nobody is told.
	put("c", e.now.Add(6*time.Hour))
	end("c")
	end("a")
	e.now = e.now.Add(7 * time.Hour)
	e.s.Flush(ctx)
	if len(*got) != 2 || strings.Contains((*got)[1], `"host":"c"`) || !strings.Contains((*got)[1], `"resolved"`) {
		t.Fatalf("got %v", (*got)[1:])
	}
	status = http.StatusInternalServerError
	put("d", time.Time{})
	for range 30 {
		e.now = e.now.Add(30 * time.Minute)
		e.s.Flush(ctx)
	}
	if n := len(*got) - 2; n != len(pauses)+1 {
		t.Errorf("%d tries", n)
	}
	if e.count(t, `SELECT count(*) FROM notify_outbox`) != 0 || e.count(t, `SELECT count(*) FROM audit_events WHERE action = ?`, ActionFailed) != 1 {
		t.Error("a message given up is not recorded or still waits")
	}
	// The end of a problem does not overtake its beginning, which failed once.
	put("h", time.Time{})
	e.now = e.now.Add(time.Minute)
	e.s.Flush(ctx)
	end("h")
	status = http.StatusOK
	e.now = e.now.Add(30 * time.Second)
	e.s.Flush(ctx)
	if last := (*got)[len(*got)-1]; !strings.Contains(last, `"problem"`) || strings.Index(last, `"problem"`) > strings.Index(last, `"resolved"`) {
		t.Errorf("got %s", last)
	}
	status = http.StatusInternalServerError
	// One queued late has its own tries, and an end is told where the
	// beginning was.
	put("f", time.Time{})
	for range len(pauses) {
		e.now = e.now.Add(2 * time.Hour)
		e.s.Flush(ctx)
	}
	put("g", time.Time{})
	e.now = e.now.Add(time.Hour)
	e.s.Flush(ctx)
	if e.count(t, `SELECT count(*) FROM notify_outbox WHERE pair = 'p-g'`) != 1 || e.count(t, `SELECT count(*) FROM notify_outbox WHERE pair = 'p-f'`) != 0 {
		t.Error("a new message was given up with an old one")
	}
	if _, err := e.db.ExecContext(ctx, `UPDATE notify_outbox SET created_at = '2020-01-01T00:00:00Z', not_before = '2099-01-01T00:00:00Z'`); err != nil {
		t.Fatal(err)
	}
	e.s.Flush(ctx)
	if e.count(t, `SELECT count(*) FROM notify_outbox`) != 0 || e.count(t, `SELECT count(*) FROM audit_events WHERE action = ? AND details LIKE '%too_old%'`, ActionFailed) != 1 {
		t.Error("an old message went without a trace")
	}
	// Sealed: nothing leaves, nothing is lost or counted.
	put("e", time.Time{})
	e.v.Seal()
	e.now = e.now.Add(time.Hour)
	before := len(*got)
	e.s.Flush(ctx)
	if len(*got) != before || e.count(t, `SELECT count(*) FROM notify_outbox WHERE attempts = 0`) != 1 {
		t.Error("a sealed vault did not hold the message back")
	}
}

// smtpServer speaks enough SMTP for one mail.
type smtpServer struct {
	tls      *tls.Config
	starttls bool
	methods  string
	mu       sync.Mutex
	log      []string
	body     string
	clear    []string // what came before TLS
}

func (m *smtpServer) serve(t *testing.T, implicit bool) string {
	t.Helper()
	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go m.talk(c, implicit)
		}
	}()
	return ln.Addr().String()
}

func (m *smtpServer) talk(c net.Conn, secure bool) {
	defer func() { _ = c.Close() }()
	if secure {
		c = tls.Server(c, m.tls)
	}
	r := bufio.NewReader(c)
	say := func(s string) { _, _ = io.WriteString(c, s+"\r\n") }
	say("220 mail.example ready")
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return
		}
		line = strings.TrimSpace(line)
		m.mu.Lock()
		m.log = append(m.log, line)
		if !secure {
			m.clear = append(m.clear, line)
		}
		m.mu.Unlock()
		verb, _, _ := strings.Cut(strings.ToUpper(line), " ")
		switch verb {
		case "EHLO":
			say("250-mail.example")
			if m.starttls && !secure {
				say("250-STARTTLS")
			}
			say("250 AUTH " + m.methods)
		case "STARTTLS":
			say("220 go")
			c, secure = tls.Server(c, m.tls), true
			r = bufio.NewReader(c)
		case "AUTH":
			if strings.HasSuffix(line, "LOGIN") {
				for _, ask := range []string{"Username:", "Password:"} {
					say("334 " + base64.StdEncoding.EncodeToString([]byte(ask)))
					got, _ := r.ReadString('\n')
					b, _ := base64.StdEncoding.DecodeString(strings.TrimSpace(got))
					m.mu.Lock()
					m.log = append(m.log, "login "+string(b))
					m.mu.Unlock()
				}
			}
			say("235 ok")
		case "DATA":
			say("354 go")
			var b strings.Builder
			for {
				l, err := r.ReadString('\n')
				if err != nil || l == ".\r\n" {
					break
				}
				b.WriteString(l)
			}
			m.mu.Lock()
			m.body = b.String()
			m.mu.Unlock()
			say("250 queued")
		case "QUIT":
			say("221 bye")
			return
		default:
			say("250 ok")
		}
	}
}

func TestMail(t *testing.T) {
	t.Parallel()
	srv := httptest.NewUnstartedServer(nil)
	srv.StartTLS()
	cert, conf := srv.Certificate(), srv.TLS.Clone()
	conf.NextProtos = nil
	srv.Close()
	for name, tc := range map[string]struct {
		implicit, starttls bool
		methods            string
		untrusted          bool
		want               error
	}{
		"STARTTLS":            {false, true, "PLAIN LOGIN", false, nil},
		"TLS from the start":  {true, false, "PLAIN", false, nil},
		"LOGIN only":          {false, true, "LOGIN", false, nil},
		"no encryption":       {false, false, "PLAIN", false, errNoTLS},
		"unknown certificate": {false, true, "PLAIN", true, errTLS},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			e := newEnv(t)
			e.trust(cert)
			if tc.untrusted {
				e.s.cfg.roots = x509.NewCertPool()
			}
			m := &smtpServer{tls: conf, starttls: tc.starttls, methods: tc.methods}
			e.wires.to = m.serve(t, tc.implicit)
			e.s.cfg.Guard.Resolver.(names)["example.com"] = "203.0.113.25"
			c, err := e.s.Save(t.Context(), "u", e.ws, "", Change{Name: "Mail", Kind: KindEmail, Enabled: true, Secret: []byte("mail-password"),
				Mail: Mail{Host: "example.com", Port: 587, Implicit: tc.implicit, Username: "robot", From: "lumarack@example.com", To: []string{"a@example.com", "b@example.com"}}})
			if err != nil {
				t.Fatal(err)
			}
			err = e.s.send(t.Context(), e.ws, c, "Täm A", []Item{{Event: EventProblem, Host: "web-01\r\nBcc: x@example.com", What: "the service nginx failed", At: e.now}})
			if !errors.Is(err, tc.want) || tc.want == nil && err != nil {
				t.Fatalf("%v, want %v", err, tc.want)
			}
			m.mu.Lock()
			defer m.mu.Unlock()
			if strings.Contains(strings.Join(m.clear, "|"), "AUTH") {
				t.Error("the login went out unencrypted")
			}
			if tc.want != nil {
				if m.body != "" {
					t.Error("the mail went out")
				}
				return
			}
			head, text, _ := strings.Cut(m.body, "\r\n\r\n")
			if strings.Contains(head, "\r\nBcc:") || !strings.Contains(head, "To: a@example.com, b@example.com") || !strings.Contains(strings.ReplaceAll(text, "=\r\n", ""), "service nginx failed") {
				t.Errorf("mail %q", m.body)
			}
			if log := strings.Join(m.log, "|"); strings.Count(log, "RCPT") != 2 || !strings.Contains(log, "login mail-password") && !strings.Contains(log, "AUTH PLAIN") {
				t.Errorf("log %s", log)
			}
		})
	}
}
