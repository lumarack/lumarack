package api

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"

	"github.com/lumarack/lumarack/internal/core/audit"
	"github.com/lumarack/lumarack/internal/core/fleet"
	"github.com/lumarack/lumarack/internal/core/inventory"
	"github.com/lumarack/lumarack/internal/core/macro"
	"github.com/lumarack/lumarack/internal/core/org"
	"github.com/lumarack/lumarack/internal/core/rbac"
	"github.com/lumarack/lumarack/internal/core/recording"
	"github.com/lumarack/lumarack/internal/core/sshx"
	"github.com/lumarack/lumarack/internal/core/vault"
	"github.com/lumarack/lumarack/internal/store"
)

// shellServer is an SSH server on a loopback listener that accepts root
// with one password and runs an echo shell: each line comes back as
// "echo: <line>", and "exit" ends it with status 3. The sshx dialer sends
// every connection here, whatever the endpoint's address.
type shellServer struct {
	ln  net.Listener
	key ssh.Signer
	// files serves the "sftp" subsystem, starting in /home/root.
	files sftp.Handlers
	// hangs receives a value each time a read of /hostile/hang starts.
	hangs chan struct{}

	// pub, when set, logs root in too.
	pub atomic.Pointer[ssh.PublicKey]
	// passwordToo wants the password after that key.
	passwordToo atomic.Bool

	mu          sync.Mutex
	conns, open int
	// execs are the commands exec requests carried (T9.1).
	execs []string
}

// statsOutput is what a Linux host answers the statistics command with.
const statsOutput = "@@LRS:uname@@\nLinux\n@@LRS:uptime@@\n3600.00 7000.00\n@@LRS:loadavg@@\n0.25 0.50 1.00 1/100 42\n" +
	"@@LRS:stat@@\ncpu  100 0 0 900 0 0 0 0 0 0\n@@LRS:meminfo@@\nMemTotal: 8000 kB\nMemAvailable: 2000 kB\n" +
	"SwapTotal: 0 kB\nSwapFree: 0 kB\n@@LRS:netdev@@\nInter-|Receive|Transmit\n face |bytes|bytes\n" +
	"  eth0: 10 1 0 0 0 0 0 0 20 1 0 0 0 0 0 0\n@@LRS:df@@\nFilesystem 1024-blocks Used Available Capacity Mounted on\n" +
	"/dev/sda1 1000 400 600 40% /\n@@LRS:end@@\n"

// failCommand is a command the shell server fails with status 2.
const failCommand = "lr-test fail"

func (s *shellServer) ran() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.execs)
}

func newShellServer(t *testing.T) *shellServer {
	t.Helper()
	_, k, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sg, err := ssh.NewSignerFromKey(k)
	if err != nil {
		t.Fatal(err)
	}
	var lc net.ListenConfig
	ln, err := lc.Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	files := sftp.InMemHandler()
	files.FileList = hostileLister{files.FileList}
	hangs := make(chan struct{}, 16)
	files.FileGet = hostileReader{FileReader: files.FileGet, hangs: hangs}
	s := &shellServer{ln: ln, key: sg, files: files, hangs: hangs}
	password := func(m ssh.ConnMetadata, p []byte) (*ssh.Permissions, error) {
		if m.User() == "root" && string(p) == "right-pw" {
			return nil, nil
		}
		return nil, errors.New("denied")
	}
	cfg := &ssh.ServerConfig{PasswordCallback: password, PublicKeyCallback: func(m ssh.ConnMetadata, k ssh.PublicKey) (*ssh.Permissions, error) {
		if p := s.pub.Load(); p != nil && m.User() == "root" && bytes.Equal((*p).Marshal(), k.Marshal()) {
			if s.passwordToo.Load() {
				return nil, &ssh.PartialSuccessError{Next: ssh.ServerAuthCallbacks{PasswordCallback: password}}
			}
			return nil, nil
		}
		return nil, errors.New("denied")
	}}
	cfg.AddHostKey(sg)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go s.serve(c, cfg)
		}
	}()
	return s
}

func (s *shellServer) serve(c net.Conn, cfg *ssh.ServerConfig) {
	defer func() { _ = c.Close() }()
	sc, chans, reqs, err := ssh.NewServerConn(c, cfg)
	if err != nil {
		return
	}
	s.count(1)
	defer s.count(-1)
	go ssh.DiscardRequests(reqs)
	for nc := range chans {
		if nc.ChannelType() == "direct-tcpip" {
			// A port forward's channel: an echo service stands in for its
			// destination (T8.D2).
			if ch, creqs, err := nc.Accept(); err == nil {
				go ssh.DiscardRequests(creqs)
				go func() { _, _ = io.Copy(ch, ch); _ = ch.Close() }()
			}
			continue
		}
		if nc.ChannelType() != "session" {
			_ = nc.Reject(ssh.UnknownChannelType, "no")
			continue
		}
		ch, creqs, err := nc.Accept()
		if err != nil {
			continue
		}
		go func() {
			for r := range creqs {
				var sub struct{ Name string }
				if r.Type == "subsystem" && ssh.Unmarshal(r.Payload, &sub) == nil && sub.Name == "sftp" {
					_ = r.Reply(true, nil)
					go func() {
						srv := sftp.NewRequestServer(ch, s.files, sftp.WithStartDirectory("/home/root"))
						_ = srv.Serve()
						_ = srv.Close()
					}()
					continue
				}
				if r.Type == "exec" {
					var p struct{ Command string }
					_ = ssh.Unmarshal(r.Payload, &p)
					s.mu.Lock()
					s.execs = append(s.execs, p.Command)
					s.mu.Unlock()
					_ = r.Reply(true, nil)
					if p.Command == failCommand {
						// A run's failing command (T9.3b): stderr and status 2.
						_, _ = io.WriteString(ch.Stderr(), "oops\n")
						_, _ = ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Code uint32 }{2}))
						_ = ch.Close()
						continue
					}
					_, _ = io.WriteString(ch, statsOutput)
					_, _ = ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Code uint32 }{0}))
					_ = ch.Close()
					continue
				}
				_ = r.Reply(r.Type == "pty-req" || r.Type == "shell", nil)
				if r.Type == "shell" {
					go func() {
						sc := bufio.NewScanner(ch)
						// A PTY turns the CR of a MultiExec line into a
						// newline; this shell ends a line at either.
						sc.Split(scanCRLines)
						for sc.Scan() {
							if sc.Text() == "exit" {
								_, _ = ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Code uint32 }{3}))
								break
							}
							_, _ = io.WriteString(ch, "echo: "+sc.Text()+"\r\n")
						}
						_ = ch.Close()
					}()
				}
			}
		}()
	}
	_ = sc.Wait()
}

// scanCRLines splits at a CR or an LF.
func scanCRLines(data []byte, atEOF bool) (int, []byte, error) {
	if i := bytes.IndexAny(data, "\r\n"); i >= 0 {
		return i + 1, data[:i], nil
	}
	if atEOF && len(data) > 0 {
		return len(data), data, nil
	}
	return 0, nil, nil
}

// hostileLister reports a size of 2^64-1 for /hostile/huge, as a hostile
// device could (X4).
type hostileLister struct{ sftp.FileLister }

func (h hostileLister) Filelist(r *sftp.Request) (sftp.ListerAt, error) {
	if r.Filepath == "/hostile/huge" && r.Method == "Stat" {
		return fileInfos{hugeInfo{}}, nil
	}
	return h.FileLister.Filelist(r)
}

type fileInfos []os.FileInfo

func (f fileInfos) ListAt(out []os.FileInfo, off int64) (int, error) {
	if off >= int64(len(f)) {
		return 0, io.EOF
	}
	n := copy(out, f[off:])
	if n < len(out) {
		return n, io.EOF
	}
	return n, nil
}

type hugeInfo struct{}

func (hugeInfo) Name() string       { return "huge" }
func (hugeInfo) Size() int64        { return -1 }
func (hugeInfo) Mode() os.FileMode  { return 0o644 }
func (hugeInfo) ModTime() time.Time { return time.Time{} }
func (hugeInfo) IsDir() bool        { return false }
func (hugeInfo) Sys() any           { return nil }

// hostileReader never answers opening /hostile/hang for reading, and
// fails reading /hostile/short after 4 bytes.
type hostileReader struct {
	sftp.FileReader
	hangs chan struct{}
}

func (h hostileReader) Fileread(r *sftp.Request) (io.ReaderAt, error) {
	if r.Filepath == "/hostile/hang" {
		select {
		case h.hangs <- struct{}{}:
		default:
		}
		<-r.Context().Done()
		return nil, os.ErrClosed
	}
	ra, err := h.FileReader.Fileread(r)
	if err == nil && r.Filepath == "/hostile/short" {
		ra = shortReader{ra}
	}
	return ra, err
}

// shortReader fails every read past the first 4 bytes of /hostile/short,
// as a device that drops the transfer midway.
type shortReader struct{ io.ReaderAt }

func (s shortReader) ReadAt(p []byte, off int64) (int, error) {
	if off >= 4 {
		return 0, os.ErrPermission
	}
	if len(p) > int(4-off) {
		p = p[:4-off]
	}
	n, err := s.ReaderAt.ReadAt(p, off)
	if err == nil {
		err = os.ErrPermission
	}
	return n, err
}

func (s *shellServer) count(d int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if d > 0 {
		s.conns++
	}
	s.open += d
}

// state returns how many connections were accepted and how many are open.
func (s *shellServer) state() (conns, open int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.conns, s.open
}

func (s *shellServer) DialContext(ctx context.Context, network, _ string) (net.Conn, error) {
	var d net.Dialer
	return d.DialContext(ctx, network, s.ln.Addr().String())
}

// terminalHarness serves the API on an httptest server with the real sshx
// service. Workspace A holds db-01 with a pinned key and a root profile.
type terminalHarness struct {
	credentialHarness
	inv   *inventory.Service
	rbac  *rbac.Service
	shell *shellServer
	ssh   *sshx.Service
	url   string
	host  inventory.Host
	ep    inventory.Endpoint
	now   time.Time
	cfg   *Config // the harness server's config, for a server of its own
	// rec records terminals (T8.D3); its policy is off until a test sets
	// it. recDir holds its files, and free is the free disk space it sees.
	rec    *recording.Service
	recDir string
	free   *atomic.Uint64
	// runs runs commands on many hosts (T9.3b).
	runs *fleet.Service
	// macros stores macros (T9.5a).
	macros *macro.Service
}

func newTerminalHarness(t *testing.T) terminalHarness {
	t.Helper()
	return newTerminalHarnessWith(t, nil)
}

// newTerminalHarnessWith is newTerminalHarness with more configuration.
func newTerminalHarnessWith(t *testing.T, more func(*Config)) terminalHarness {
	t.Helper()
	return newTerminalHarnessRec(t, more, nil)
}

// newTerminalHarnessRec is newTerminalHarnessWith with the recording
// service's configuration tuned too (T8.D3).
func newTerminalHarnessRec(t *testing.T, more func(*Config), recTune func(*recording.Config)) terminalHarness {
	t.Helper()
	shell := newShellServer(t)
	now := time.Date(2026, 11, 30, 23, 0, 0, 0, time.UTC) // an hour before the fake sessions expire
	var inv *inventory.Service
	var authz *rbac.Service
	var svc *sshx.Service
	var saved *Config
	var rec *recording.Service
	var runs *fleet.Service
	var macros *macro.Service
	recDir := filepath.Join(t.TempDir(), "recordings")
	free := &atomic.Uint64{}
	free.Store(100 << 30)
	ch := newCredentialHarnessWith(t, func(cfg *Config, db *store.DB, log *audit.Log, a *rbac.Service, v *vault.Service) {
		saved = cfg
		inv, authz = inventory.New(db.DB, log, a), a
		cfg.Inventory, cfg.Members, cfg.Now = inv, a, func() time.Time { return now }
		svc = sshx.New(sshx.Config{DB: db.DB, Audit: log, Authz: a, Inventory: inv,
			Credentials: cfg.Credentials.(sshx.Credentials), Vault: v, Dialer: shell, StatsInterval: 30 * time.Millisecond})
		cfg.HostKeys, cfg.Terminals, cfg.Files, cfg.SSHAsks = svc, svc, svc, svc
		var err error
		rcfg := recording.Config{DB: db.DB, Audit: log, Authz: a, Inventory: inv, Vault: v,
			Dir: recDir, FreeSpace: func(string) (uint64, error) { return free.Load(), nil }}
		if recTune != nil {
			recTune(&rcfg)
		}
		if rec, err = recording.New(rcfg); err != nil {
			t.Fatal(err)
		}
		cfg.Recordings = rec
		if runs, err = fleet.New(fleet.Config{DB: db.DB, Audit: log, Authz: a, Inventory: inv, Vault: v, SSH: svc,
			Dir: filepath.Join(t.TempDir(), "runs")}); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			_ = runs.Close(ctx)
		})
		cfg.Runs = runs
		macros = macro.New(db.DB, log)
		cfg.Macros = macros
		cfg.terminalCheckInterval, cfg.terminalPingInterval = 20*time.Millisecond, 50*time.Millisecond
		cfg.filesCheckInterval = 20 * time.Millisecond
		if more != nil {
			more(cfg)
		}
	})
	th := terminalHarness{credentialHarness: ch, inv: inv, rbac: authz, shell: shell, ssh: svc, now: now, cfg: saved,
		rec: rec, recDir: recDir, free: free, runs: runs, macros: macros}
	var err error
	if th.host, err = inv.CreateHost(t.Context(), "u-root", ch.a.ID, inventory.NewHost{Name: "db-01"}); err != nil {
		t.Fatal(err)
	}
	if th.ep, err = inv.CreateEndpoint(t.Context(), "u-root", ch.a.ID, th.host.ID,
		inventory.NewEndpoint{Kind: "ssh", Address: "198.51.100.10"}); err != nil {
		t.Fatal(err)
	}
	p := th.mkProfile(t, th.root, ch.a.ID, `{"name":"root","kind":"ssh","username":"root","secret":"right-pw"}`)
	if err := inv.SetHostSettings(t.Context(), "u-root", ch.a.ID, th.host.ID,
		org.Settings{SSHCredentialProfile: &p.ID}); err != nil {
		t.Fatal(err)
	}
	res, err := svc.ScanHostKey(t.Context(), "u-ops", ch.a.ID, th.host.ID, th.ep.ID)
	if !errors.Is(err, sshx.ErrHostKeyUnconfirmed) {
		t.Fatalf("scan: %v", err)
	}
	if err := svc.ConfirmHostKey(t.Context(), "u-root", ch.a.ID, th.host.ID, th.ep.ID, res.Fingerprint); err != nil {
		t.Fatal(err)
	}
	h := ch.h
	// Handlers of hijacked WebSocket connections outlive srv.Close and
	// still write audit events as their sessions end; the cleanup waits
	// for them so the database is closed, and on Windows its file can be
	// removed, only after the last one returns.
	var handlers sync.WaitGroup
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		handlers.Add(1)
		defer handlers.Done()
		r.Host = testHost // the allowed host; httptest listens on an IP
		h.ServeHTTP(w, r)
	}))
	t.Cleanup(srv.Close)
	// Runs before srv.Close and after the dialed connections' CloseNow.
	t.Cleanup(func() {
		done := make(chan struct{})
		go func() { handlers.Wait(); close(done) }()
		select {
		case <-done:
		case <-time.After(10 * time.Second):
			t.Error("terminal handlers still running after the test")
		}
	})
	th.url = "ws" + strings.TrimPrefix(srv.URL, "http")
	return th
}

func (th terminalHarness) path(ws, host, ep string) string {
	return "/api/workspaces/" + ws + "/hosts/" + host + "/endpoints/" + ep + "/terminal?cols=80&rows=24"
}

// dialOpts are the options of a browser on the app's page: its cookie,
// Origin and CSRF subprotocol. Each field can be changed per test.
type dialOpts struct {
	cookie, origin, path string
	protocols            []string
}

func (th terminalHarness) opts(cookie string) dialOpts {
	return dialOpts{cookie: cookie, origin: "http://" + testHost, path: th.path(th.a.ID, th.host.ID, th.ep.ID),
		protocols: []string{terminalProtocol, csrfProtocolPrefix + csrfToken(cookie)}}
}

// dial returns the connection, or the status of the refused upgrade.
func (th terminalHarness) dial(t *testing.T, o dialOpts) (*websocket.Conn, int, error) {
	t.Helper()
	hdr := http.Header{}
	if o.origin != "" {
		hdr.Set("Origin", o.origin)
	}
	if o.cookie != "" {
		hdr.Set("Cookie", SessionCookie+"="+o.cookie)
	}
	c, resp, err := websocket.Dial(t.Context(), th.url+o.path, &websocket.DialOptions{HTTPHeader: hdr,
		Subprotocols: o.protocols})
	status := 0
	if resp != nil {
		status = resp.StatusCode
		if resp.Body != nil {
			_ = resp.Body.Close()
		}
	}
	if c != nil {
		c.SetReadLimit(1 << 20)
		t.Cleanup(func() { _ = c.CloseNow() })
	}
	return c, status, err
}

// open dials and waits for the connected message.
func (th terminalHarness) open(t *testing.T, cookie string) *websocket.Conn {
	t.Helper()
	c, _, err := th.dial(t, th.opts(cookie))
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	if typ, b := read(t, c); typ != websocket.MessageText || string(b) != `{"type":"connected"}` {
		t.Fatalf("first message %v %s", typ, b)
	}
	return c
}

func read(t *testing.T, c *websocket.Conn) (websocket.MessageType, []byte) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), waitBudget(t))
	defer cancel()
	typ, b, err := c.Read(ctx)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	return typ, b
}

func send(t *testing.T, c *websocket.Conn, typ websocket.MessageType, b string) {
	t.Helper()
	if err := c.Write(t.Context(), typ, []byte(b)); err != nil {
		t.Fatalf("write: %v", err)
	}
}

// typeIn sends b as typed input: a binary frame tagged 0x00 (T9.4).
func typeIn(t *testing.T, c *websocket.Conn, b string) {
	t.Helper()
	send(t, c, websocket.MessageBinary, "\x00"+b)
}

// closed reads until the server closes and returns the close status and
// reason.
func closed(t *testing.T, c *websocket.Conn) (websocket.StatusCode, string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), waitBudget(t))
	defer cancel()
	for {
		_, _, err := c.Read(ctx)
		if err == nil {
			continue
		}
		var ce websocket.CloseError
		if !errors.As(err, &ce) {
			t.Fatalf("read: %v", err)
		}
		return ce.Code, ce.Reason
	}
}

// refused reads the error message and the close of a refused terminal.
func refused(t *testing.T, c *websocket.Conn) terminalError {
	t.Helper()
	typ, b := read(t, c)
	e := decodeInto[terminalError](t, b)
	if typ != websocket.MessageText || e.Type != "error" {
		t.Fatalf("message %s", b)
	}
	if code, reason := closed(t, c); code != closeRefused || reason != e.Code {
		t.Fatalf("close %d %q, want %d %q", code, reason, closeRefused, e.Code)
	}
	return e
}

// waitBudget bounds how long a test waits for something that must happen.
// It is a failure bound, not a pace: a passing test returns as soon as the
// event arrives, so the bound can be generous, and it is derived from the
// test's own deadline so that a loaded machine (a full make check runs
// every package at once, under -race) does not turn slowness into failure.
func waitBudget(t *testing.T) time.Duration {
	t.Helper()
	const most = 2 * time.Minute
	if d, ok := t.Deadline(); ok {
		if left := time.Until(d) / 2; left < most {
			return max(left, time.Second)
		}
	}
	return most
}

func waitUntil(t *testing.T, what string, ok func() bool) {
	t.Helper()
	deadline := time.Now().Add(waitBudget(t))
	for !ok() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

type eventRow struct{ action, result, details string }

func (th terminalHarness) events(t *testing.T, actions ...string) []eventRow {
	t.Helper()
	rows, err := th.db.QueryContext(t.Context(), `SELECT action, result, details FROM audit_events ORDER BY seq`)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	var out []eventRow
	for rows.Next() {
		var e eventRow
		if err := rows.Scan(&e.action, &e.result, &e.details); err != nil {
			t.Fatal(err)
		}
		for _, a := range actions {
			if e.action == a {
				out = append(out, e)
			}
		}
	}
	return out
}

// TestTerminalAcceptance: an operator's browser opens a terminal, types,
// resizes and exits; the start and end events share the ssh.connect
// connection ID, and nothing typed or shown reaches an event or the log.
func TestTerminalAcceptance(t *testing.T) {
	t.Parallel()
	th := newTerminalHarness(t)
	c := th.open(t, th.ops)
	const marker = "MARKER-51f0"
	typeIn(t, c, marker+"\n")
	if typ, b := read(t, c); typ != websocket.MessageBinary || string(b) != "echo: "+marker+"\r\n" {
		t.Fatalf("echo %v %q", typ, b)
	}
	send(t, c, websocket.MessageText, `{"type":"resize","cols":132,"rows":40}`)
	typeIn(t, c, "exit\n")
	if code, reason := closed(t, c); code != websocket.StatusNormalClosure || reason != "remote_exit" {
		t.Fatalf("close %d %q", code, reason)
	}
	waitUntil(t, "end event", func() bool { return len(th.events(t, sshx.ActionSession)) == 2 })
	evs := th.events(t, sshx.ActionConnect, sshx.ActionSession)
	if len(evs) != 3 || evs[0].action != sshx.ActionConnect || evs[0].result != "success" {
		t.Fatalf("events %+v", evs)
	}
	conn := decodeInto[map[string]any](t, []byte(evs[0].details))["connection"]
	for i, phase := range []string{"start", "end"} {
		d := decodeInto[map[string]any](t, []byte(evs[i+1].details))
		if d["phase"] != phase || d["connection"] != conn || conn == nil {
			t.Fatalf("event %d: %s", i+1, evs[i+1].details)
		}
	}
	if !strings.Contains(evs[2].details, `"reason":"remote_exit"`) || !strings.Contains(evs[2].details, `"exit_status":3`) {
		t.Fatalf("end event %s", evs[2].details)
	}
	var all strings.Builder
	for _, e := range th.events(t, sshx.ActionConnect, sshx.ActionSession, ActionAccessDenied) {
		all.WriteString(e.details)
	}
	if strings.Contains(all.String(), marker) || strings.Contains(th.logs.String(), marker) ||
		strings.Contains(all.String(), "right-pw") || strings.Contains(th.logs.String(), "right-pw") {
		t.Fatal("terminal content or the password reached an event or the log")
	}
	waitUntil(t, "chain closed", func() bool { _, open := th.shell.state(); return open == 0 })
}

// Every check before the upgrade refuses without dialing the device.
func TestTerminalUpgradeChecks(t *testing.T) {
	t.Parallel()
	th := newTerminalHarness(t)
	conns, _ := th.shell.state()
	good := th.opts(th.ops)
	tests := []struct {
		name string
		edit func(*dialOpts)
		want int
	}{
		{"no session", func(o *dialOpts) { o.cookie = "" }, http.StatusUnauthorized},
		{"unknown session", func(o *dialOpts) { o.cookie = "token-999" }, http.StatusUnauthorized},
		{"no origin", func(o *dialOpts) { o.origin = "" }, http.StatusForbidden},
		{"null origin", func(o *dialOpts) { o.origin = "null" }, http.StatusForbidden},
		{"foreign origin", func(o *dialOpts) { o.origin = "http://evil.example" }, http.StatusForbidden},
		{"BMC subdomain", func(o *dialOpts) { o.origin = "http://bmc-1." + testHost }, http.StatusForbidden},
		{"other scheme", func(o *dialOpts) { o.origin = "https://" + testHost }, http.StatusForbidden},
		{"no CSRF protocol", func(o *dialOpts) { o.protocols = []string{terminalProtocol} }, http.StatusForbidden},
		{"wrong CSRF token", func(o *dialOpts) {
			o.protocols = []string{terminalProtocol, csrfProtocolPrefix + csrfToken(th.viewer)}
		}, http.StatusForbidden},
		{"two CSRF tokens", func(o *dialOpts) {
			o.protocols = append(o.protocols, csrfProtocolPrefix+"x")
		}, http.StatusForbidden},
		{"viewer", func(o *dialOpts) {
			*o = th.opts(th.viewer)
		}, http.StatusForbidden},
		{"not a member", func(o *dialOpts) {
			p := o.path
			*o = th.opts(th.otherTeam)
			o.path = p
		}, http.StatusNotFound},
		{"bad size", func(o *dialOpts) { o.path = strings.Replace(o.path, "cols=80", "cols=501", 1) }, http.StatusBadRequest},
		{"no size", func(o *dialOpts) { o.path = strings.Split(o.path, "?")[0] }, http.StatusBadRequest},
	}
	for _, tc := range tests {
		o := good
		o.protocols = append([]string(nil), good.protocols...)
		tc.edit(&o)
		if _, code, err := th.dial(t, o); err == nil || code != tc.want {
			t.Errorf("%s: status %d, %v; want %d", tc.name, code, err, tc.want)
		}
	}
	// A plain GET is not an upgrade.
	rec := th.do(t, req{method: "GET", path: good.path, cookie: th.ops})
	if rec.Code != http.StatusBadRequest {
		t.Errorf("plain GET: %d %s", rec.Code, rec.Body)
	}
	// A reset password blocks the route like every other.
	restricted := th.auth.restrictedSession()
	if _, code, _ := th.dial(t, th.opts(restricted)); code != http.StatusForbidden {
		t.Errorf("restricted session: %d", code)
	}
	if n, _ := th.shell.state(); n != conns {
		t.Fatalf("refused upgrades dialed the device: %d connections", n-conns)
	}
	// The server answers with the terminal protocol only, never the token.
	c := th.open(t, th.ops)
	if c.Subprotocol() != terminalProtocol {
		t.Fatalf("subprotocol %q", c.Subprotocol())
	}
}

// Another workspace's admin cannot reach A's host through B's path.
func TestTerminalOtherWorkspace(t *testing.T) {
	t.Parallel()
	th := newTerminalHarness(t)
	conns, _ := th.shell.state()
	o := th.opts(th.otherTeam)
	o.path = th.path(th.b.ID, th.host.ID, th.ep.ID)
	c, _, err := th.dial(t, o)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	if e := refused(t, c); e.Code != "not_found" {
		t.Fatalf("refusal %+v", e)
	}
	if n, _ := th.shell.state(); n != conns {
		t.Fatal("dialed another workspace's endpoint")
	}
}

// A terminal ends, and its chain closes, when the browser's session ends,
// the user loses connect, the vault seals, or the session expires.
func TestTerminalEnds(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name   string
		reason string
		end    func(*testing.T, terminalHarness, string)
	}{
		{"logout", "session_ended", func(t *testing.T, th terminalHarness, tok string) {
			if rec := th.do(t, req{method: "POST", path: "/api/logout", cookie: tok}); rec.Code != http.StatusNoContent {
				t.Fatalf("logout: %d %s", rec.Code, rec.Body)
			}
		}},
		{"session deleted", "session_ended", func(t *testing.T, th terminalHarness, tok string) {
			if err := th.auth.Revoke(t.Context(), tok); err != nil {
				t.Fatal(err)
			}
		}},
		{"membership removed", "access_revoked", func(t *testing.T, th terminalHarness, _ string) {
			if err := th.rbac.RemoveMembership(t.Context(), "u-root", "u-ops", th.a.ID); err != nil {
				t.Fatal(err)
			}
		}},
		{"role lowered", "access_revoked", func(t *testing.T, th terminalHarness, _ string) {
			if err := th.rbac.SetMembership(t.Context(), "u-root", "u-ops", th.a.ID, rbac.RoleViewer); err != nil {
				t.Fatal(err)
			}
		}},
		{"vault sealed", "sealed", func(_ *testing.T, th terminalHarness, _ string) { th.vault.Seal() }},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			th := newTerminalHarness(t)
			c := th.open(t, th.ops)
			tc.end(t, th, th.ops)
			if code, reason := closed(t, c); code != websocket.StatusNormalClosure || reason != tc.reason {
				t.Fatalf("close %d %q", code, reason)
			}
			waitUntil(t, "chain closed", func() bool { _, open := th.shell.state(); return open == 0 })
			waitUntil(t, "end event", func() bool {
				evs := th.events(t, sshx.ActionSession)
				return len(evs) == 2 && strings.Contains(evs[1].details, `"reason":"`+tc.reason+`"`)
			})
		})
	}
}

// The session's absolute expiry ends the terminal.
func TestTerminalExpiry(t *testing.T) {
	t.Parallel()
	th := newTerminalHarness(t)
	th.auth.mu.Lock()
	s := th.auth.sessions[th.ops]
	s.ExpiresAt = th.now.Add(100 * time.Millisecond)
	th.auth.sessions[th.ops] = s
	th.auth.mu.Unlock()
	c := th.open(t, th.ops)
	if code, reason := closed(t, c); code != websocket.StatusNormalClosure || reason != "expired" {
		t.Fatalf("close %d %q", code, reason)
	}
}

// Closing the browser's socket closes the SSH chain and records why.
func TestTerminalClientClose(t *testing.T) {
	t.Parallel()
	th := newTerminalHarness(t)
	c := th.open(t, th.ops)
	if err := c.Close(websocket.StatusNormalClosure, ""); err != nil {
		t.Fatal(err)
	}
	waitUntil(t, "chain closed", func() bool { _, open := th.shell.state(); return open == 0 })
	waitUntil(t, "end event", func() bool {
		evs := th.events(t, sshx.ActionSession)
		return len(evs) == 2 && strings.Contains(evs[1].details, `"reason":"client_closed"`)
	})
}

// Oversized and unknown messages close the socket.
func TestTerminalMessageBounds(t *testing.T) {
	t.Parallel()
	th := newTerminalHarness(t)
	tests := []struct {
		name string
		typ  websocket.MessageType
		msg  string
		want websocket.StatusCode
	}{
		{"oversized input", websocket.MessageBinary, strings.Repeat("x", maxTerminalMessage+1), websocket.StatusMessageTooBig},
		{"unknown control", websocket.MessageText, `{"type":"exec","cmd":"id"}`, websocket.StatusPolicyViolation},
		{"extra field", websocket.MessageText, `{"type":"resize","cols":80,"rows":24,"x":1}`, websocket.StatusPolicyViolation},
		{"too wide", websocket.MessageText, `{"type":"resize","cols":501,"rows":24}`, websocket.StatusPolicyViolation},
		{"zero rows", websocket.MessageText, `{"type":"resize","cols":80,"rows":0}`, websocket.StatusPolicyViolation},
		{"not JSON", websocket.MessageText, `resize`, websocket.StatusPolicyViolation},
		{"activity with a size", websocket.MessageText, `{"type":"active","cols":80,"rows":24}`, websocket.StatusPolicyViolation},
		{"stats without on", websocket.MessageText, `{"type":"stats"}`, websocket.StatusPolicyViolation},
		{"stats on as text", websocket.MessageText, `{"type":"stats","on":"yes"}`, websocket.StatusPolicyViolation},
		{"stats with a size", websocket.MessageText, `{"type":"stats","on":true,"cols":80}`, websocket.StatusPolicyViolation},
		{"stats with a command", websocket.MessageText, `{"type":"stats","on":true,"cmd":"id"}`, websocket.StatusPolicyViolation},
		{"resize with on", websocket.MessageText, `{"type":"resize","cols":80,"rows":24,"on":true}`, websocket.StatusPolicyViolation},
		{"activity with on", websocket.MessageText, `{"type":"active","on":false}`, websocket.StatusPolicyViolation},
		{"long control", websocket.MessageText, `{"type":"resize","cols":80,"rows":24}` + strings.Repeat(" ", maxControlMessage),
			websocket.StatusPolicyViolation},
	}
	for _, tc := range tests {
		c := th.open(t, th.ops)
		_ = c.Write(t.Context(), tc.typ, []byte(tc.msg))
		if code, _ := closed(t, c); code != tc.want {
			t.Errorf("%s: close %d, want %d", tc.name, code, tc.want)
		}
	}
	waitUntil(t, "chains closed", func() bool { _, open := th.shell.state(); return open == 0 })
}

// drain reads and discards c's messages until it closes, as a browser
// does. The socket then answers the server's pings: one left unread
// fails its ping after terminalPongTimeout and its terminal ends, which
// frees a slot when opening many terminals is slow.
func drain(c *websocket.Conn) {
	go func() {
		for {
			if _, _, err := c.Read(context.Background()); err != nil {
				return
			}
		}
	}()
}

// A user holds at most maxTerminalsPerUser terminals and opens at most
// terminalOpensPerUser a minute.
func TestTerminalLimits(t *testing.T) {
	t.Parallel()
	th := newTerminalHarness(t)
	var open []*websocket.Conn
	for range maxTerminalsPerUser {
		c := th.open(t, th.ops)
		drain(c)
		open = append(open, c)
	}
	c, _, err := th.dial(t, th.opts(th.ops))
	if err != nil {
		t.Fatal(err)
	}
	if e := refused(t, c); e.Code != "limit" {
		t.Fatalf("over the cap: %+v", e)
	}
	// Another user is not affected.
	open = append(open, th.open(t, th.root))
	for _, c := range open {
		_ = c.Close(websocket.StatusNormalClosure, "")
	}
	// The device's chains end before the registry releases the user's slots,
	// so wait for the slots, which the next opens count against.
	waitUntil(t, "terminals closed", func() bool {
		_, n := th.shell.state()
		return n == 0 && th.srv.terminals.held("u-ops") == 0
	})
	for range terminalOpensPerUser - maxTerminalsPerUser {
		c := th.open(t, th.ops)
		_ = c.Close(websocket.StatusNormalClosure, "")
	}
	c, _, err = th.dial(t, th.opts(th.ops))
	if err != nil {
		t.Fatal(err)
	}
	if e := refused(t, c); e.Code != "rate" {
		t.Fatalf("over the rate: %+v", e)
	}
}

// A refused open sends the reason's constant text, never the device's.
func TestTerminalRefusalMessage(t *testing.T) {
	t.Parallel()
	th := newTerminalHarness(t)
	if err := th.ssh.ResetHostKey(t.Context(), "u-root", th.a.ID, th.host.ID, th.ep.ID); err != nil {
		t.Fatal(err)
	}
	c, _, err := th.dial(t, th.opts(th.ops))
	if err != nil {
		t.Fatal(err)
	}
	if e := refused(t, c); e.Code != "host_key_unconfirmed" || !strings.Contains(e.Message, "admin must confirm") {
		t.Fatalf("refusal %+v", e)
	}
	if evs := th.events(t, sshx.ActionSession); len(evs) != 0 {
		t.Fatalf("session events for a refused connection: %+v", evs)
	}
}

func TestRouterRejectsBadWebSocketDeclarations(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		pattern string
		access  access
	}{
		{"POST /api/w/{workspace}/x", workspace(rbac.PermConnect)},
		{"GET /api/w/x", workspace(rbac.PermConnect)},
		{"GET /api/x", authenticated()},
		{"GET /api/x", public()},
	} {
		func() {
			defer func() {
				if recover() == nil {
					t.Errorf("%s %s: websocket did not panic", tc.pattern, tc.access)
				}
			}()
			testRouter(&fakeAuth{}, denyAll{}, nil).websocket(tc.pattern, tc.access,
				func(http.ResponseWriter, *http.Request, liveSession) {})
		}()
	}
}

// upgradeHeader marks a request as a WebSocket upgrade.
func upgradeHeader() http.Header {
	// Sec-Fetch-Site passes the download route's check before the
	// session.
	return http.Header{"Connection": {"Upgrade"}, "Upgrade": {"websocket"}, "Sec-Fetch-Site": {"same-origin"}}
}

// routeHeader is upgradeHeader, plus the content type of an upload on the
// upload route, so that a request reaches the session check of any route.
func routeHeader(method, path string) http.Header {
	h := upgradeHeader()
	if ct := routeCType(method, path); ct != "" {
		h.Set("Content-Type", ct)
	}
	return h
}

// routeCType is the content type of an upload on the upload route, or "".
func routeCType(method, path string) string {
	if method == http.MethodPut && strings.HasSuffix(path, "/sftp/file") {
		return "application/octet-stream"
	}
	return ""
}

// An idle login ends its terminal, even while the remote makes xterm.js
// answer with input (T4); the browser's activity reports keep it alive.
//
// The idle time starts once the terminal is open (the first check after
// setIdle), so a slow open on a busy machine does not count.
func TestTerminalIdle(t *testing.T) {
	t.Parallel()
	const idle = time.Second
	setIdle := func(th terminalHarness) time.Time {
		th.auth.mu.Lock()
		defer th.auth.mu.Unlock()
		th.auth.idle, th.auth.seen = idle, nil
		return time.Now()
	}
	t.Run("input without activity", func(t *testing.T) {
		t.Parallel()
		th := newTerminalHarness(t)
		c := th.open(t, th.ops)
		start := setIdle(th)
		stop := make(chan struct{})
		defer close(stop)
		go func() {
			// Replies such as a cursor position report: input, not activity.
			for {
				select {
				case <-stop:
					return
				case <-time.After(25 * time.Millisecond):
				}
				if c.Write(context.Background(), websocket.MessageBinary, []byte("\x00\x1b[1;1R")) != nil {
					return
				}
			}
		}()
		if code, reason := closed(t, c); code != websocket.StatusNormalClosure || reason != "session_ended" {
			t.Fatalf("close %d %q", code, reason)
		}
		if time.Since(start) < idle {
			t.Fatal("ended before the idle time")
		}
	})
	t.Run("activity", func(t *testing.T) {
		t.Parallel()
		th := newTerminalHarness(t)
		c := th.open(t, th.ops)
		start := setIdle(th)
		for time.Since(start) < 5*idle/2 {
			send(t, c, websocket.MessageText, `{"type":"active"}`)
			time.Sleep(25 * time.Millisecond)
		}
		// Still open after more than twice the idle time: the echo comes back.
		typeIn(t, c, "still here\n")
		if typ, b := read(t, c); typ != websocket.MessageBinary || string(b) != "echo: still here\r\n" {
			t.Fatalf("read %v %q", typ, b)
		}
		if code, reason := closed(t, c); code != websocket.StatusNormalClosure || reason != "session_ended" {
			t.Fatalf("close after activity stopped: %d %q", code, reason)
		}
	})
}

// An admin's pin reset ends the terminals that were checked against it.
func TestTerminalPinReset(t *testing.T) {
	t.Parallel()
	th := newTerminalHarness(t)
	c := th.open(t, th.ops)
	if err := th.ssh.ResetHostKey(t.Context(), "u-root", th.a.ID, th.host.ID, th.ep.ID); err != nil {
		t.Fatal(err)
	}
	if code, reason := closed(t, c); code != websocket.StatusNormalClosure || reason != "pin_revoked" {
		t.Fatalf("close %d %q", code, reason)
	}
	waitUntil(t, "chain closed", func() bool { _, open := th.shell.state(); return open == 0 })
}

// Shutdown ends every terminal with "shutdown" and waits for its end
// event.
func TestTerminalShutdown(t *testing.T) {
	t.Parallel()
	th := newTerminalHarness(t)
	s := NewServer(*th.cfg)
	var lc net.ListenConfig
	ln, err := lc.Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	served := make(chan error, 1)
	go func() { served <- s.Serve(ctx, ln) }()

	var conns []*websocket.Conn
	for _, tok := range []string{th.ops, th.root} {
		o := th.opts(tok)
		c, resp, err := websocket.Dial(t.Context(), "ws://"+ln.Addr().String()+o.path, &websocket.DialOptions{
			Host: testHost, Subprotocols: o.protocols,
			HTTPHeader: http.Header{"Origin": {o.origin}, "Cookie": {SessionCookie + "=" + tok}}})
		if resp != nil && resp.Body != nil {
			_ = resp.Body.Close()
		}
		if err != nil {
			t.Fatalf("dial: %v", err)
		}
		t.Cleanup(func() { _ = c.CloseNow() })
		if _, b := read(t, c); string(b) != `{"type":"connected"}` {
			t.Fatalf("first message %s", b)
		}
		conns = append(conns, c)
	}
	cancel()
	for _, c := range conns {
		if code, reason := closed(t, c); code != websocket.StatusNormalClosure || reason != "shutdown" {
			t.Fatalf("close %d %q", code, reason)
		}
	}
	if err := <-served; err != nil {
		t.Fatalf("serve: %v", err)
	}
	// Serve returned after the end events were written.
	n := 0
	for _, e := range th.events(t, sshx.ActionSession) {
		if strings.Contains(e.details, `"reason":"shutdown"`) {
			n++
		}
	}
	if n != 2 {
		t.Fatalf("%d shutdown end events", n)
	}
}

// held is how many terminals the registry counts against user.
func (g *terminalRegistry) held(user string) int {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.byUser[user]
}
