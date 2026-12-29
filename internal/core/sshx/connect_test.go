package sshx

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"

	"github.com/lumarack/lumarack/internal/core/credential"
	"github.com/lumarack/lumarack/internal/core/inventory"
	"github.com/lumarack/lumarack/internal/core/org"
	"github.com/lumarack/lumarack/internal/core/rbac"
	"github.com/lumarack/lumarack/internal/core/vault"
)

// countingCreds counts credential.UseForHost calls.
type countingCreds struct {
	*credential.Service
	mu   sync.Mutex
	uses int
}

func (c *countingCreds) UseForHost(ctx context.Context, actorID, workspaceID, hostID, profileID string, k credential.Kind, to credential.Address) (credential.Credential, error) {
	c.mu.Lock()
	c.uses++
	c.mu.Unlock()
	return c.Service.UseForHost(ctx, actorID, workspaceID, hostID, profileID, k, to)
}

func (c *countingCreds) count() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.uses
}

// device is an in-process SSH server that accepts one user with a password
// or a public key, answers exec requests, and forwards direct-tcpip
// channels through the fake network, resolving names itself.
type device struct {
	key      ssh.Signer
	user     string
	password string
	authKey  ssh.PublicKey
	net      *fakeNet
	stall    bool
	hole     *holeConn
	// noPTY refuses PTY requests; deaf leaves global requests such as
	// keepalives unanswered.
	noPTY, deaf bool
	// drop ends the connection when a password arrives, and second takes
	// the right one as the first of two factors.
	drop, second bool
	secondKey    bool // the same for the right key
	// afterKey is what the server wants after the right key: "password", or
	// "question" for questions. With second it then wants a code as well.
	// relist makes it list the key again beside the password, and hangUp end
	// the connection when the password arrives.
	afterKey       string
	relist, hangUp bool
	// only is the one kind of login the server takes, "password",
	// "publickey" or "question", which asks questions (default one, for the
	// password); old makes it know outdated encryption only.
	only      string
	questions []string
	visible   bool
	mute      bool // it refuses before it asks
	asked     int
	old       bool
	// files, when set, serves the "sftp" subsystem from it, starting in
	// home.
	files *sftp.Handlers
	home  string
	// run, when set, answers exec requests: it writes to ch and returns
	// the exit status, or false to send none. maxSessions refuses session
	// channels beyond that many open at once (0: no limit).
	run         func(cmd string, ch ssh.Channel) (uint32, bool)
	maxSessions int

	mu     sync.Mutex
	open   int
	shells int
	execs  []string
	// requests are the request types of sessions that ran exec.
	requests []string
	tries    int
	// passwords are those sent after the key.
	passwords []string
	forwards  []string
	sizes     []string
	sessions  int
	closed    int
}

func (d *device) tried() {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.tries++
}

func (d *device) authTries() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.tries
}

func (d *device) timesAsked() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.asked
}

func (d *device) forwarded() []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return slices.Clone(d.forwards)
}

// lateConn hangs up after the other side did, so that it reads what was sent
// before the end.
type lateConn struct{ net.Conn }

func (c lateConn) Close() error {
	go func() {
		_ = c.SetReadDeadline(time.Now().Add(10 * time.Second))
		_, _ = io.Copy(io.Discard, c.Conn)
		_ = c.Conn.Close()
	}()
	return nil
}

// afterTheKey is the second step of a server that wants a password as well.
func (d *device) afterTheKey(raw net.Conn) error {
	check := func(p string) (*ssh.Permissions, error) {
		d.mu.Lock()
		d.passwords = append(d.passwords, p)
		d.mu.Unlock()
		if d.hangUp {
			_ = raw.Close()
		}
		if p != d.password || d.hangUp {
			return nil, errors.New("denied")
		}
		if d.second {
			return nil, &ssh.PartialSuccessError{Next: ssh.ServerAuthCallbacks{
				KeyboardInteractiveCallback: func(ssh.ConnMetadata, ssh.KeyboardInteractiveChallenge) (*ssh.Permissions, error) {
					return nil, errors.New("denied")
				}}}
		}
		return nil, nil
	}
	switch d.afterKey {
	case "password":
		next := ssh.ServerAuthCallbacks{
			PasswordCallback: func(_ ssh.ConnMetadata, p []byte) (*ssh.Permissions, error) { return check(string(p)) }}
		if d.relist {
			next.PublicKeyCallback = func(ssh.ConnMetadata, ssh.PublicKey) (*ssh.Permissions, error) { return nil, errors.New("denied") }
		}
		return &ssh.PartialSuccessError{Next: next}
	case "question":
		return &ssh.PartialSuccessError{Next: ssh.ServerAuthCallbacks{
			KeyboardInteractiveCallback: func(_ ssh.ConnMetadata, ask ssh.KeyboardInteractiveChallenge) (*ssh.Permissions, error) {
				last := ""
				for _, q := range d.questions {
					a, err := ask("", "", []string{q}, []bool{false})
					if err != nil || len(a) != 1 {
						return nil, errors.New("denied")
					}
					last = a[0]
				}
				return check(last)
			}}}
	}
	return nil
}

func (d *device) sentPasswords() []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return slices.Clone(d.passwords)
}

func (d *device) serve(raw net.Conn) {
	cfg := &ssh.ServerConfig{
		PasswordCallback: func(m ssh.ConnMetadata, p []byte) (*ssh.Permissions, error) {
			d.tried()
			if d.drop {
				_ = raw.Close()
				return nil, errors.New("gone")
			}
			if d.password != "" && m.User() == d.user && string(p) == d.password {
				if d.second {
					return nil, &ssh.PartialSuccessError{Next: ssh.ServerAuthCallbacks{
						KeyboardInteractiveCallback: func(ssh.ConnMetadata, ssh.KeyboardInteractiveChallenge) (*ssh.Permissions, error) {
							return nil, errors.New("denied")
						}}}
				}
				return nil, nil
			}
			return nil, errors.New("denied")
		},
		PublicKeyCallback: func(m ssh.ConnMetadata, k ssh.PublicKey) (*ssh.Permissions, error) {
			d.tried()
			if d.authKey != nil && m.User() == d.user && bytes.Equal(k.Marshal(), d.authKey.Marshal()) {
				if next := d.afterTheKey(raw); next != nil {
					return nil, next
				}
				if d.secondKey {
					return nil, &ssh.PartialSuccessError{Next: ssh.ServerAuthCallbacks{
						KeyboardInteractiveCallback: func(ssh.ConnMetadata, ssh.KeyboardInteractiveChallenge) (*ssh.Permissions, error) {
							return nil, errors.New("denied")
						}}}
				}
				return nil, nil
			}
			return nil, errors.New("denied")
		},
	}
	switch d.only {
	case "password":
		cfg.PublicKeyCallback = nil
	case "publickey":
		cfg.PasswordCallback = nil
	case "question":
		password := cfg.PasswordCallback
		cfg.PasswordCallback, cfg.PublicKeyCallback = nil, nil
		cfg.KeyboardInteractiveCallback = func(m ssh.ConnMetadata, ask ssh.KeyboardInteractiveChallenge) (*ssh.Permissions, error) {
			d.mu.Lock()
			d.asked++
			d.mu.Unlock()
			if d.mute {
				return nil, errors.New("denied")
			}
			q := d.questions
			if q == nil {
				q = []string{"Password: "}
			}
			if _, err := ask("", "Welcome", nil, nil); err != nil {
				return nil, err
			}
			echos := make([]bool, len(q))
			for i := range echos {
				echos[i] = d.visible
			}
			answers, err := ask("", "", q, echos)
			if err != nil || len(q) == 0 {
				return nil, errors.New("denied")
			}
			return password(m, []byte(answers[0]))
		}
	}
	if d.old {
		raw = lateConn{raw}
		cfg.Ciphers = []string{"aes128-cbc"}
	}
	cfg.AddHostKey(d.key)
	hc := &holeConn{Conn: raw, closed: make(chan struct{})}
	d.mu.Lock()
	d.hole = hc
	d.mu.Unlock()
	c := newAsyncConn(hc)
	defer func() { _ = c.Close() }()
	sc, chans, reqs, err := ssh.NewServerConn(c, cfg)
	if err != nil {
		return
	}
	defer func() { _ = sc.Close() }()
	if !d.deaf {
		go ssh.DiscardRequests(reqs)
	}
	for nc := range chans {
		switch nc.ChannelType() {
		case "session":
			d.mu.Lock()
			full := d.maxSessions > 0 && d.open >= d.maxSessions
			if !full {
				d.open++
			}
			d.mu.Unlock()
			if full {
				_ = nc.Reject(ssh.ResourceShortage, "no more sessions")
				continue
			}
			go d.session(nc)
		case "direct-tcpip":
			go d.forward(nc)
		default:
			_ = nc.Reject(ssh.UnknownChannelType, "no")
		}
	}
}

func (d *device) session(nc ssh.NewChannel) {
	ch, reqs, err := nc.Accept()
	if err != nil {
		d.mu.Lock()
		d.open--
		d.mu.Unlock()
		return
	}
	d.mu.Lock()
	d.sessions++
	d.mu.Unlock()
	defer func() {
		_ = ch.Close()
		d.mu.Lock()
		d.closed++
		d.open--
		d.mu.Unlock()
	}()
	var seen []string
	for r := range reqs {
		seen = append(seen, r.Type)
		switch r.Type {
		case "exec":
			var p struct{ Command string }
			_ = ssh.Unmarshal(r.Payload, &p)
			d.mu.Lock()
			d.execs = append(d.execs, p.Command)
			d.requests = append(d.requests, seen...)
			d.mu.Unlock()
			_ = r.Reply(true, nil)
			if d.run != nil {
				code, send := d.run(p.Command, ch)
				if send {
					_, _ = ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Code uint32 }{code}))
				}
				return
			}
			_, _ = io.WriteString(ch, "hello from "+d.user)
			_, _ = ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Code uint32 }{0}))
			return
		case "pty-req":
			var p struct {
				Term                      string
				Cols, Rows, Width, Height uint32
				Modes                     string
			}
			ok := !d.noPTY && ssh.Unmarshal(r.Payload, &p) == nil && p.Term == "xterm-256color"
			if ok {
				d.size(p.Cols, p.Rows)
			}
			_ = r.Reply(ok, nil)
		case "window-change":
			var p struct{ Cols, Rows, Width, Height uint32 }
			if ssh.Unmarshal(r.Payload, &p) == nil {
				d.size(p.Cols, p.Rows)
			}
		case "shell":
			d.mu.Lock()
			d.shells++
			d.mu.Unlock()
			_ = r.Reply(true, nil)
			go func() {
				d.echo(ch)
				_ = ch.Close()
			}()
		case "subsystem":
			var p struct{ Name string }
			ok := d.files != nil && ssh.Unmarshal(r.Payload, &p) == nil && p.Name == "sftp"
			_ = r.Reply(ok, nil)
			if ok {
				go func() {
					srv := sftp.NewRequestServer(ch, *d.files, sftp.WithStartDirectory(d.home))
					_ = srv.Serve()
					_ = srv.Close()
				}()
			}
		default:
			_ = r.Reply(false, nil)
		}
	}
}

// ran returns the commands exec requests carried, and the request types
// of their sessions up to each exec.
func (d *device) ran() (cmds, requests []string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return slices.Clone(d.execs), slices.Clone(d.requests)
}

func (d *device) size(cols, rows uint32) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.sizes = append(d.sizes, fmt.Sprintf("%dx%d", cols, rows))
}

func (d *device) state() (sizes []string, sessions, closed int) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return slices.Clone(d.sizes), d.sessions, d.closed
}

// echo is a shell that echoes each line and exits with status 3 on "exit".
func (d *device) echo(ch ssh.Channel) {
	sc := bufio.NewScanner(ch)
	for sc.Scan() {
		if sc.Text() == "exit" {
			_, _ = ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Code uint32 }{3}))
			return
		}
		switch sc.Text() {
		case "nostatus":
			return
		case "lose":
			d.net.reset()
			return
		case "bye":
			d.mu.Lock()
			hole := d.hole
			d.mu.Unlock()
			_ = hole.Close()
			return
		}
		if _, err := io.WriteString(ch, "echo: "+sc.Text()+"\r\n"); err != nil {
			return
		}
	}
}

// holeConn stops delivering what it reads once stopped is set, until it
// is closed.
type holeConn struct {
	net.Conn
	stopped atomic.Bool
	closed  chan struct{}
	once    sync.Once
}

func (h *holeConn) Read(p []byte) (int, error) {
	n, err := h.Conn.Read(p)
	if h.stopped.Load() {
		<-h.closed
		return 0, net.ErrClosed
	}
	return n, err
}

func (h *holeConn) Close() error {
	h.once.Do(func() { close(h.closed) })
	return h.Conn.Close()
}

// failedHop returns the details of the hop a failure event names.
func failedHop(t *testing.T, ev event) map[string]any {
	t.Helper()
	i, _ := ev.details["failed_hop"].(float64)
	hops, _ := ev.details["hops"].([]any)
	if int(i) >= len(hops) {
		t.Fatalf("event: %s", ev.raw)
	}
	hop, _ := hops[int(i)].(map[string]any)
	return hop
}

func (d *device) forward(nc ssh.NewChannel) {
	if d.stall {
		// Accepts the channel, then stops reading its connection: a
		// black-holed link, where not even the channel's close is answered.
		if _, reqs, err := nc.Accept(); err == nil {
			go ssh.DiscardRequests(reqs)
		}
		d.mu.Lock()
		d.hole.stopped.Store(true)
		d.mu.Unlock()
		return
	}
	var p struct {
		Host     string
		Port     uint32
		OrigHost string
		OrigPort uint32
	}
	if err := ssh.Unmarshal(nc.ExtraData(), &p); err != nil {
		_ = nc.Reject(ssh.ConnectionFailed, "bad request")
		return
	}
	addr := net.JoinHostPort(p.Host, strconv.Itoa(int(p.Port)))
	d.mu.Lock()
	d.forwards = append(d.forwards, addr)
	d.mu.Unlock()
	conn, err := d.net.DialContext(context.Background(), "tcp", addr)
	if err != nil {
		_ = nc.Reject(ssh.ConnectionFailed, "secret-jump-text")
		return
	}
	ch, reqs, err := nc.Accept()
	if err != nil {
		_ = conn.Close()
		return
	}
	go ssh.DiscardRequests(reqs)
	go func() {
		_, _ = io.Copy(ch, conn)
		_ = ch.Close()
	}()
	_, _ = io.Copy(conn, ch)
	_ = conn.Close()
}

// at serves d at addr.
func (e *env) at(addr string, d *device) *device {
	d.net = e.net
	e.net.serve(addr, d.serve)
	return d
}

func (e *env) profile(t *testing.T, name, user string, st credential.SecretType, secret []byte) string {
	t.Helper()
	p, err := e.creds.CreateProfile(t.Context(), e.admin, e.ws, credential.NewProfile{Name: name,
		Kind: credential.KindSSH, SecretType: st, Username: user, Secret: secret})
	if err != nil {
		t.Fatal(err)
	}
	return p.ID
}

func (e *env) override(t *testing.T, hostID string, st org.Settings) {
	t.Helper()
	if err := e.inv.SetHostSettings(t.Context(), "actor", e.ws, hostID, st); err != nil {
		t.Fatal(err)
	}
}

// confirmPending pins the endpoint's pending key as an admin.
func (e *env) confirmPending(t *testing.T, hostID, epID string) {
	t.Helper()
	v, err := e.s.HostKey(t.Context(), e.admin, e.ws, hostID, epID)
	if err != nil || v.Pending == nil {
		t.Fatalf("view: %+v, %v", v, err)
	}
	if err := e.s.ConfirmHostKey(t.Context(), e.admin, e.ws, hostID, epID, v.Pending.Fingerprint); err != nil {
		t.Fatal(err)
	}
}

func (e *env) connect(t *testing.T, actor, hostID, epID string) (*Client, error) {
	t.Helper()
	c, err := e.s.Connect(t.Context(), actor, e.ws, hostID, epID)
	if c != nil {
		t.Cleanup(func() { _ = c.Close() })
	}
	return c, err
}

func ed25519PEM(t *testing.T) (ssh.PublicKey, []byte) {
	t.Helper()
	pub, k, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	b, err := ssh.MarshalPrivateKey(k, "")
	if err != nil {
		t.Fatal(err)
	}
	sp, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return sp, pem.EncodeToMemory(b)
}

func (e *env) lastUsed(t *testing.T, profileID string) bool {
	t.Helper()
	p, err := e.creds.Profile(t.Context(), e.ws, profileID)
	if err != nil {
		t.Fatal(err)
	}
	return p.LastUsedAt != nil
}

// An operator connects through two jump hosts. Each hop is confirmed by an
// admin after a refused attempt left its key pending, and each uses its own
// profile.
func TestConnectThroughJumpHosts(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	tgt, tgtEP := e.mkHost(t, e.ws, "db-02", "db.internal")
	j1, j1EP := e.mkHost(t, e.ws, "jump-1", "198.51.100.21")
	j2, j2EP := e.mkHost(t, e.ws, "jump-2", "198.51.100.22")
	j1Pub, j1PEM := ed25519PEM(t)
	pT := e.profile(t, "target", "root", credential.SecretPassword, []byte("pw-target"))
	pJ1 := e.profile(t, "jump 1", "jump1", credential.SecretPrivateKey, j1PEM)
	pJ2 := e.profile(t, "jump 2", "jump2", credential.SecretPassword, []byte("pw-jump2"))
	e.override(t, tgt.ID, org.Settings{SSHCredentialProfile: &pT, SSHUser: new("ops"), JumpHost: &j1.ID})
	e.override(t, j1.ID, org.Settings{SSHCredentialProfile: &pJ1, JumpHost: &j2.ID})
	e.override(t, j2.ID, org.Settings{SSHCredentialProfile: &pJ2})
	dT := e.at("db.internal:22", &device{key: edKey(t), user: "ops", password: "pw-target"})
	dJ1 := e.at("198.51.100.21:22", &device{key: ecKey(t), user: "jump1", authKey: j1Pub})
	dJ2 := e.at("198.51.100.22:22", &device{key: edKey(t), user: "jump2", password: "pw-jump2"})

	if v, err := e.s.HostKey(t.Context(), e.admin, e.ws, tgt.ID, tgtEP.ID); err != nil ||
		len(v.JumpChain) != 2 || v.JumpChain[0] != (HostRef{j1.ID, "jump-1"}) ||
		v.JumpChain[1] != (HostRef{j2.ID, "jump-2"}) || v.JumpChainRefused {
		t.Fatalf("view: %+v, %v", v, err)
	}

	steps := []struct {
		host, ep string
		d        *device
	}{{j2.ID, j2EP.ID, dJ2}, {j1.ID, j1EP.ID, dJ1}, {tgt.ID, tgtEP.ID, dT}}
	for i, st := range steps {
		// The unconfirmed hop refuses the chain before any credential
		// goes to it, and its key is left for an admin.
		uses := e.cc.count()
		if _, err := e.connect(t, e.oper, tgt.ID, tgtEP.ID); !errors.Is(err, ErrHostKeyUnconfirmed) {
			t.Fatalf("hop %d: %v", i, err)
		}
		ev := e.wantEvent(t, ActionConnect, "failure")
		if ev.details["failed_hop"] != float64(i) || ev.details["error"] != ErrHostKeyUnconfirmed.Error() {
			t.Errorf("hop %d event: %s", i, ev.raw)
		}
		if st.d.authTries() != 0 || e.cc.count()-uses != i {
			t.Fatalf("hop %d: %d auth tries, %d credential uses", i, st.d.authTries(), e.cc.count()-uses)
		}
		e.confirmPending(t, st.host, st.ep)
	}

	before := e.cc.count()
	c, err := e.connect(t, e.oper, tgt.ID, tgtEP.ID)
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	if e.cc.count() != before+3 {
		t.Errorf("credential uses %d, want %d", e.cc.count(), before+3)
	}
	sess, err := c.newSession()
	if err != nil {
		t.Fatal(err)
	}
	out, err := sess.Output("id")
	if err != nil || string(out) != "hello from ops" {
		t.Fatalf("exec: %q, %v", out, err)
	}
	// The jump hosts forwarded each attempt that got past them; a name
	// behind a jump host is resolved by the jump host.
	if d := dJ2.forwarded(); len(d) != 3 || d[2] != "198.51.100.21:22" {
		t.Errorf("jump 2 forwarded %v", d)
	}
	if d := dJ1.forwarded(); len(d) != 2 || d[1] != "db.internal:22" {
		t.Errorf("jump 1 forwarded %v", d)
	}
	ev := e.wantEvent(t, ActionConnect, "success")
	tfp := ssh.FingerprintSHA256(dT.key.PublicKey())
	if ev.details["fingerprint"] != tfp || c.Fingerprint != tfp || len(c.Hops) != 3 {
		t.Errorf("event %s, client %v", ev.raw, c)
	}
	for i, want := range []struct{ host, ep, profile string }{{j2.ID, j2EP.ID, pJ2}, {j1.ID, j1EP.ID, pJ1},
		{tgt.ID, tgtEP.ID, pT}} {
		hop, _ := ev.details["hops"].([]any)[i].(map[string]any)
		if hop["host"] != want.host || hop["endpoint"] != want.ep || hop["profile"] != want.profile ||
			hop["fingerprint"] == nil || c.Hops[i].ProfileID != want.profile {
			t.Errorf("hop %d: %v", i, hop)
		}
		if !e.lastUsed(t, want.profile) {
			t.Errorf("profile of hop %d not marked used", i)
		}
	}
	for _, f := range []string{"%v", "%+v", "%#v", "%s"} {
		if s := fmt.Sprintf(f, c); strings.Contains(s, "pw-") || strings.Contains(s, "PRIVATE") || !strings.Contains(s, tgt.ID) {
			t.Errorf("%s: %s", f, s)
		}
	}
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}

	// A jump host whose key changed refuses the chain, keeps its pin and
	// gets nothing.
	oldFP := ssh.FingerprintSHA256(dJ1.key.PublicKey())
	dJ1b := e.at("198.51.100.21:22", &device{key: edKey(t), user: "jump1", authKey: j1Pub})
	if _, err := e.connect(t, e.oper, tgt.ID, tgtEP.ID); !errors.Is(err, ErrHostKeyChanged) {
		t.Fatalf("changed jump host: %v", err)
	}
	ev = e.wantEvent(t, ActionConnect, "failure")
	if hop := failedHop(t, ev); hop["pinned_fingerprint"] != oldFP || hop["endpoint"] != j1EP.ID ||
		ev.details["fingerprint"] != nil || dJ1b.authTries() != 0 {
		t.Errorf("event %s, tries %d", ev.raw, dJ1b.authTries())
	}
	if v, _ := e.s.HostKey(t.Context(), e.admin, e.ws, j1.ID, j1EP.ID); v.Pinned == nil ||
		v.Pinned.Fingerprint != oldFP || v.Pending == nil {
		t.Errorf("view: %+v", v)
	}
}

func TestConnectChangedKey(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	p := e.profile(t, "root", "root", credential.SecretPassword, []byte("pw"))
	e.override(t, e.host.ID, org.Settings{SSHCredentialProfile: &p})
	old := edKey(t)
	e.pin(t, old)
	d := e.at(epAddr+":22", &device{key: edKey(t), user: "root", password: "pw"})
	if _, err := e.connect(t, e.oper, e.host.ID, e.ep.ID); !errors.Is(err, ErrHostKeyChanged) {
		t.Fatalf("connect: %v", err)
	}
	if d.authTries() != 0 || e.cc.count() != 0 || e.lastUsed(t, p) {
		t.Fatalf("credential sent to a changed key: %d tries, %d uses", d.authTries(), e.cc.count())
	}
	ev := e.wantEvent(t, ActionConnect, "failure")
	if hop := failedHop(t, ev); hop["pinned_fingerprint"] != ssh.FingerprintSHA256(old.PublicKey()) ||
		hop["fingerprint"] != ssh.FingerprintSHA256(d.key.PublicKey()) {
		t.Errorf("event: %s", ev.raw)
	}
	if v := e.view(t); v.Pinned.Fingerprint != ssh.FingerprintSHA256(old.PublicKey()) || v.Pending == nil {
		t.Errorf("view: %+v", v)
	}
}

func TestConnectRefusals(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name  string
		setup func(t *testing.T, e *env) string // returns the actor
		want  error
	}{
		{"viewer", func(_ *testing.T, e *env) string { return e.viewer }, rbac.ErrForbidden},
		{"sealed", func(_ *testing.T, e *env) string { e.vault.Seal(); return e.oper }, vault.ErrSealed},
		{"no profile", func(_ *testing.T, e *env) string { return e.oper }, ErrNoCredential},
		{"BMC profile", func(t *testing.T, e *env) string {
			p, err := e.creds.CreateProfile(t.Context(), e.admin, e.ws, credential.NewProfile{Name: "bmc",
				Kind: credential.KindBMC, SecretType: credential.SecretPassword, Username: "admin", Secret: []byte("x")})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := e.db.ExecContext(t.Context(), `UPDATE hosts SET setting_overrides = json_object('ssh_credential_profile', ?)
				WHERE id = ?`, p.ID, e.host.ID); err != nil {
				t.Fatal(err)
			}
			return e.oper
		}, ErrNoCredential},
		{"denied address behind a jump host", func(t *testing.T, e *env) string {
			p := e.profile(t, "root", "root", credential.SecretPassword, []byte("pw"))
			j, _ := e.mkHost(t, e.ws, "jump", "198.51.100.21")
			e.override(t, e.host.ID, org.Settings{SSHCredentialProfile: &p, JumpHost: &j.ID})
			e.override(t, j.ID, org.Settings{SSHCredentialProfile: &p})
			if _, err := e.db.ExecContext(t.Context(), `UPDATE endpoints SET address = '169.254.169.254' WHERE id = ?`,
				e.ep.ID); err != nil {
				t.Fatal(err)
			}
			return e.oper
		}, ErrDeniedAddress},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			e := newEnv(t)
			e.at(epAddr+":22", &device{key: edKey(t)})
			actor := c.setup(t, e)
			if _, err := e.connect(t, actor, e.host.ID, e.ep.ID); !errors.Is(err, c.want) {
				t.Fatalf("connect: %v, want %v", err, c.want)
			}
			if e.net.dialCount() != 0 {
				t.Errorf("dialed %v", e.net.dials)
			}
			if ev := e.wantEvent(t, ActionConnect, "failure"); ev.details["error"] != c.want.Error() {
				t.Errorf("event: %s", ev.raw)
			}
		})
	}
}

func TestJumpChainRefused(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name  string
		setup func(t *testing.T, e *env)
		want  error
	}{
		{"loop through a folder setting", func(t *testing.T, e *env) {
			// The jump host is in the folder whose setting names it, so it
			// inherits itself.
			j, _ := e.mkHost(t, e.ws, "jump", "198.51.100.21")
			if err := e.org.SetFolderSettings(t.Context(), "actor", e.ws, e.folder, org.Settings{JumpHost: &j.ID}); err != nil {
				t.Fatal(err)
			}
		}, ErrJumpChain},
		{"back to the target", func(t *testing.T, e *env) {
			j, _ := e.mkHost(t, e.ws, "jump", "198.51.100.21")
			e.override(t, e.host.ID, org.Settings{JumpHost: &j.ID})
			e.override(t, j.ID, org.Settings{JumpHost: &e.host.ID})
		}, ErrJumpChain},
		{"five jump hosts", func(t *testing.T, e *env) { e.chain(t, 5) }, ErrJumpChain},
		{"four jump hosts", func(t *testing.T, e *env) { e.chain(t, 4) }, ErrNoCredential},
		{"no SSH endpoint", func(t *testing.T, e *env) {
			j, err := e.inv.CreateHost(t.Context(), "actor", e.ws, inventory.NewHost{Name: "jump"})
			if err != nil {
				t.Fatal(err)
			}
			e.override(t, e.host.ID, org.Settings{JumpHost: &j.ID})
		}, ErrJumpChain},
		{"two SSH endpoints", func(t *testing.T, e *env) {
			j, _ := e.mkHost(t, e.ws, "jump", "198.51.100.21")
			if _, err := e.inv.CreateEndpoint(t.Context(), "actor", e.ws, j.ID,
				inventory.NewEndpoint{Kind: "ssh", Address: "198.51.100.22"}); err != nil {
				t.Fatal(err)
			}
			e.override(t, e.host.ID, org.Settings{JumpHost: &j.ID})
		}, ErrJumpChain},
		{"jump host at the target's address", func(t *testing.T, e *env) {
			p := e.profile(t, "root", "root", credential.SecretPassword, []byte("pw"))
			j, _ := e.mkHost(t, e.ws, "jump", epAddr)
			e.override(t, e.host.ID, org.Settings{SSHCredentialProfile: &p, JumpHost: &j.ID})
			e.override(t, j.ID, org.Settings{SSHCredentialProfile: &p})
		}, ErrJumpChain},
		{"jump host of another workspace", func(t *testing.T, e *env) {
			ws2 := e.workspace(t, "w2")
			j, _ := e.mkHost(t, ws2, "jump", "198.51.100.21")
			if _, err := e.db.ExecContext(t.Context(), `UPDATE hosts SET setting_overrides = json_object('jump_host', ?)
				WHERE id = ?`, j.ID, e.host.ID); err != nil {
				t.Fatal(err)
			}
		}, ErrJumpChain},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			e := newEnv(t)
			c.setup(t, e)
			if _, err := e.connect(t, e.oper, e.host.ID, e.ep.ID); !errors.Is(err, c.want) {
				t.Fatalf("connect: %v, want %v", err, c.want)
			}
			if e.net.dialCount() != 0 {
				t.Errorf("dialed %v", e.net.dials)
			}
			if ev := e.wantEvent(t, ActionConnect, "failure"); ev.details["error"] != c.want.Error() {
				t.Errorf("event: %s", ev.raw)
			}
			if v := e.view(t); v.JumpChainRefused != errors.Is(c.want, ErrJumpChain) {
				t.Errorf("view: %+v", v)
			}
		})
	}
}

// chain puts n jump hosts in front of the env's host.
func (e *env) chain(t *testing.T, n int) {
	t.Helper()
	prev := e.host.ID
	for i := range n {
		j, _ := e.mkHost(t, e.ws, fmt.Sprintf("jump-%d", i), fmt.Sprintf("198.51.100.%d", 21+i))
		e.override(t, prev, org.Settings{JumpHost: &j.ID})
		prev = j.ID
	}
}

func isJump(err error) bool {
	_, ok := errors.AsType[*JumpHopError](err)
	return ok
}

// A jump host's missing or refused login is told apart from the host's own.
func TestConnectJumpHostLogin(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	good := e.profile(t, "root", "root", credential.SecretPassword, []byte("right"))
	e.override(t, e.host.ID, org.Settings{SSHCredentialProfile: &good})
	j, jep := e.mkHost(t, e.ws, "jump", "198.51.100.21")
	e.override(t, e.host.ID, org.Settings{SSHCredentialProfile: &good, JumpHost: &j.ID})
	if _, err := e.connect(t, e.oper, e.host.ID, e.ep.ID); !isJump(err) || !errors.Is(err, ErrNoCredential) {
		t.Fatalf("jump host without a login: %v", err)
	}
	bad := e.profile(t, "jump", "root", credential.SecretPassword, []byte("wrong"))
	e.override(t, j.ID, org.Settings{SSHCredentialProfile: &bad})
	e.at("198.51.100.21:22", &device{key: edKey(t), user: "root", password: "right"})
	if _, err := e.connect(t, e.oper, e.host.ID, e.ep.ID); !errors.Is(err, ErrHostKeyUnconfirmed) {
		t.Fatalf("jump host's key: %v", err)
	}
	e.confirmPending(t, j.ID, jep.ID)
	if _, err := e.connect(t, e.oper, e.host.ID, e.ep.ID); !isJump(err) || !errors.Is(err, ErrAuthFailed) {
		t.Fatalf("jump host refused: %v", err)
	}
}

func TestConnectAuthFailed(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	p := e.profile(t, "root", "root", credential.SecretPassword, []byte("wrong"))
	e.override(t, e.host.ID, org.Settings{SSHCredentialProfile: &p})
	key := edKey(t)
	e.pin(t, key)
	d := e.at(epAddr+":22", &device{key: key, user: "root", password: "right"})
	if _, err := e.connect(t, e.oper, e.host.ID, e.ep.ID); !errors.Is(err, ErrAuthFailed) {
		t.Fatalf("connect: %v", err)
	}
	if d.authTries() == 0 || e.lastUsed(t, p) {
		t.Errorf("tries %d", d.authTries())
	}
	e.wantEvent(t, ActionConnect, "failure")
	if _, err := e.connect(t, e.oper, e.host.ID, e.ep.ID); err == nil || isJump(err) {
		t.Errorf("the host's own refusal is reported as a jump host's: %v", err)
	}

	// The right password connects with the profile's username.
	if _, err := e.creds.UpdateProfile(t.Context(), e.admin, e.ws, p,
		credential.ProfileUpdate{Secret: []byte("right")}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.connect(t, e.oper, e.host.ID, e.ep.ID); err != nil {
		t.Fatalf("connect: %v", err)
	}
	if !e.lastUsed(t, p) {
		t.Error("profile not marked used")
	}
}

// A jump host's refusal text never reaches the error or the event.
func TestJumpHostUnreachableTarget(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	p := e.profile(t, "root", "root", credential.SecretPassword, []byte("pw"))
	tgt, tgtEP := e.mkHost(t, e.ws, "db-02", "nowhere.internal")
	j, jEP := e.mkHost(t, e.ws, "jump", "198.51.100.21")
	e.override(t, tgt.ID, org.Settings{SSHCredentialProfile: &p, JumpHost: &j.ID})
	e.override(t, j.ID, org.Settings{SSHCredentialProfile: &p})
	e.at("198.51.100.21:22", &device{key: edKey(t), user: "root", password: "pw"})
	if _, err := e.connect(t, e.oper, tgt.ID, tgtEP.ID); !errors.Is(err, ErrHostKeyUnconfirmed) {
		t.Fatalf("connect: %v", err)
	}
	e.confirmPending(t, j.ID, jEP.ID)
	_, err := e.connect(t, e.oper, tgt.ID, tgtEP.ID)
	if !errors.Is(err, ErrUnreachable) || strings.Contains(err.Error(), "secret-jump-text") {
		t.Fatalf("connect: %v", err)
	}
	if ev := e.wantEvent(t, ActionConnect, "failure"); strings.Contains(ev.raw, "secret-jump-text") ||
		ev.details["failed_hop"] != float64(1) {
		t.Errorf("event: %s", ev.raw)
	}
}

// A target behind a jump host that never answers is bounded: the jump host
// does not acknowledge the channel's close either.
func TestHandshakeBoundBehindJumpHost(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	p := e.profile(t, "root", "root", credential.SecretPassword, []byte("pw"))
	tgt, tgtEP := e.mkHost(t, e.ws, "db-02", "db.internal")
	j, jEP := e.mkHost(t, e.ws, "jump", "198.51.100.21")
	e.override(t, tgt.ID, org.Settings{SSHCredentialProfile: &p, JumpHost: &j.ID})
	e.override(t, j.ID, org.Settings{SSHCredentialProfile: &p})
	jump := e.at("198.51.100.21:22", &device{key: edKey(t), user: "root", password: "pw", stall: true})
	if _, err := e.connect(t, e.oper, tgt.ID, tgtEP.ID); !errors.Is(err, ErrHostKeyUnconfirmed) {
		t.Fatalf("connect: %v", err)
	}
	e.confirmPending(t, j.ID, jEP.ID)
	// The caller gives up once the link is dead, however long the way there
	// took.
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	var gaveUp atomic.Int64
	go func() {
		for ctx.Err() == nil {
			jump.mu.Lock()
			dead := jump.hole != nil && jump.hole.stopped.Load()
			jump.mu.Unlock()
			if dead {
				time.Sleep(100 * time.Millisecond)
				gaveUp.Store(time.Now().UnixNano())
				cancel()
				return
			}
			time.Sleep(5 * time.Millisecond)
		}
	}()
	if _, err := e.s.Connect(ctx, e.oper, e.ws, tgt.ID, tgtEP.ID); !errors.Is(err, ErrHandshake) {
		t.Fatalf("connect: %v", err)
	}
	if d := time.Since(time.Unix(0, gaveUp.Load())); d > 5*time.Second {
		t.Errorf("took %v", d)
	}
	e.wantEvent(t, ActionConnect, "failure")
}

// A host override naming another workspace's profile is no credential, and
// nothing is dialed or decrypted (T12).
func TestConnectOtherWorkspaceProfile(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ws2 := e.workspace(t, "w2")
	p2, err := e.creds.CreateProfile(t.Context(), "actor", ws2, credential.NewProfile{Name: "w2 root",
		Kind: credential.KindSSH, SecretType: credential.SecretPassword, Username: "root", Secret: []byte("pw")})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.db.ExecContext(t.Context(), `UPDATE hosts SET setting_overrides = json_object('ssh_credential_profile', ?)
		WHERE id = ?`, p2.ID, e.host.ID); err != nil {
		t.Fatal(err)
	}
	e.at(epAddr+":22", &device{key: edKey(t)})
	if _, err := e.connect(t, e.oper, e.host.ID, e.ep.ID); !errors.Is(err, ErrNoCredential) {
		t.Fatalf("connect: %v", err)
	}
	if e.net.dialCount() != 0 || e.cc.count() != 0 {
		t.Errorf("dialed %v, %d credential uses", e.net.dials, e.cc.count())
	}
	// Another workspace's IDs answer not found.
	if _, err := e.s.Connect(t.Context(), e.oper, ws2, e.host.ID, e.ep.ID); !errors.Is(err, rbac.ErrNotMember) {
		t.Errorf("through w2: %v", err)
	}
	h2, ep2 := e.mkHost(t, ws2, "other", "198.51.100.30")
	if _, err := e.s.Connect(t.Context(), e.oper, e.ws, h2.ID, ep2.ID); !errors.Is(err, ErrNotFound) {
		t.Errorf("w2's host through w1: %v", err)
	}
}

// A scan of an endpoint behind a jump host goes through the jump host: the
// jump host's own key must be confirmed first, it authenticates with its
// own profile, and the target gets no credential and needs no profile.
func TestScanThroughJumpHost(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	tgt, tgtEP := e.mkHost(t, e.ws, "db-02", "db.internal")
	j, jEP := e.mkHost(t, e.ws, "jump-1", "198.51.100.21")
	pJ := e.profile(t, "jump", "jump", credential.SecretPassword, []byte("pw-jump"))
	e.override(t, tgt.ID, org.Settings{JumpHost: &j.ID})
	e.override(t, j.ID, org.Settings{SSHCredentialProfile: &pJ})
	dT := e.at("db.internal:22", &device{key: edKey(t), user: "root", password: "pw"})
	dJ := e.at("198.51.100.21:22", &device{key: edKey(t), user: "jump", password: "pw-jump"})
	scan := func() (ScanResult, error) {
		return e.s.ScanHostKey(t.Context(), e.oper, e.ws, tgt.ID, tgtEP.ID)
	}

	// The unconfirmed jump host stops the scan and its key is left for an
	// admin; nothing is forwarded.
	res, err := scan()
	if !errors.Is(err, ErrHostKeyUnconfirmed) || res.HostID != j.ID ||
		res.Fingerprint != ssh.FingerprintSHA256(dJ.key.PublicKey()) {
		t.Fatalf("scan: %+v, %v", res, err)
	}
	ev := e.wantEvent(t, ActionHostKeyScan, "failure")
	if hop := failedHop(t, ev); hop["endpoint"] != jEP.ID || hop["fingerprint"] != res.Fingerprint ||
		ev.details["fingerprint"] != nil || dJ.authTries() != 0 || len(dJ.forwarded()) != 0 {
		t.Errorf("event %s", ev.raw)
	}
	e.confirmPending(t, j.ID, jEP.ID)

	// Through the confirmed jump host, the target's key becomes pending.
	res, err = scan()
	tfp := ssh.FingerprintSHA256(dT.key.PublicKey())
	if !errors.Is(err, ErrHostKeyUnconfirmed) || res.HostID != tgt.ID || res.Fingerprint != tfp {
		t.Fatalf("scan: %+v, %v", res, err)
	}
	ev = e.wantEvent(t, ActionHostKeyScan, "failure")
	if ev.details["fingerprint"] != tfp || ev.details["failed_hop"] != nil {
		t.Errorf("event %s", ev.raw)
	}
	if d := dJ.forwarded(); len(d) != 1 || d[0] != "db.internal:22" {
		t.Errorf("forwarded %v", d)
	}
	// While the host no longer uses the jump host the key was read
	// through, the key cannot be confirmed (T44, T45).
	e.override(t, tgt.ID, org.Settings{})
	if v, err := e.s.HostKey(t.Context(), e.admin, e.ws, tgt.ID, tgtEP.ID); err != nil || !v.ChainChanged {
		t.Fatalf("view: %+v, %v", v, err)
	}
	if err := e.s.ConfirmHostKey(t.Context(), e.admin, e.ws, tgt.ID, tgtEP.ID, tfp); !errors.Is(err, ErrChainChanged) {
		t.Fatalf("confirm after the chain changed: %v", err)
	}
	if ev := e.wantEvent(t, ActionHostKeyConfirm, "failure"); ev.details["error"] != ErrChainChanged.Error() {
		t.Errorf("event %s", ev.raw)
	}
	e.override(t, tgt.ID, org.Settings{JumpHost: &j.ID})
	if v, _ := e.s.HostKey(t.Context(), e.admin, e.ws, tgt.ID, tgtEP.ID); v.ChainChanged {
		t.Errorf("chain changed after restoring it: %+v", v)
	}
	e.confirmPending(t, tgt.ID, tgtEP.ID)

	res, err = scan()
	if err != nil || !res.Pinned || res.HostID != tgt.ID {
		t.Fatalf("scan: %+v, %v", res, err)
	}
	ev = e.wantEvent(t, ActionHostKeyScan, "success")
	hops, _ := ev.details["hops"].([]any)
	if len(hops) != 2 || ev.details["fingerprint"] != tfp {
		t.Errorf("event %s", ev.raw)
	}
	if last, _ := hops[1].(map[string]any); last["profile"] != nil || last["fingerprint"] != tfp {
		t.Errorf("target hop %v", last)
	}
	if dT.authTries() != 0 || !e.lastUsed(t, pJ) {
		t.Errorf("target auth tries %d, jump profile used %v", dT.authTries(), e.lastUsed(t, pJ))
	}

	// A jump host without a profile refuses the scan before any dial.
	e.override(t, j.ID, org.Settings{})
	dials := e.net.dialCount()
	if _, err := scan(); !errors.Is(err, ErrNoCredential) || e.net.dialCount() != dials {
		t.Errorf("no jump profile: %v, %d dials", err, e.net.dialCount()-dials)
	}
}
