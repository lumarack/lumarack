package servertools

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/lumarack/lumarack/internal/core/rbac"
	"github.com/lumarack/lumarack/internal/core/sshx"
)

const sudoPassword = "correct sudo password" // #nosec G101 -- a test value

func alive(context.Context) bool { return true }

// sudoEnv is a host whose login needs a password for sudo, which an admin
// allows there.
func sudoEnv(t *testing.T, mode Mode) env {
	t.Helper()
	e := newEnv(t, mode)
	e.ssh.probe = strings.Replace(e.ssh.probe, "root=sudo", "root=none", 1)
	e.ssh.password = sudoPassword
	if _, err := e.db.ExecContext(t.Context(), `INSERT INTO hosts (id, workspace_id, name) VALUES ('h1', 'ws', 'web-01'), ('h2', 'ws', 'db-01')`); err != nil {
		t.Fatal(err)
	}
	if err := e.s.AllowSudo(t.Context(), "u1", "ws", "h1", true); err != nil {
		t.Fatal(err)
	}
	return e
}

func (e env) on(t *testing.T) {
	t.Helper()
	if _, err := e.s.TurnOnSudo(t.Context(), e.who, []byte(sudoPassword), alive); err != nil {
		t.Fatal(err)
	}
}

// off waits for sudo to end by itself and answers why it did.
func (e env) off(t *testing.T) string {
	t.Helper()
	for range 400 {
		ev := e.events(ActionSudo)
		if last := ev[len(ev)-1]; strings.Contains(last, `"phase":"off"`) {
			return last
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("sudo did not end")
	return ""
}

func TestSudoRules(t *testing.T) {
	t.Parallel()
	e := sudoEnv(t, ModeView)
	ctx := t.Context()
	try := func(who Caller) error {
		_, err := e.s.TurnOnSudo(ctx, who, []byte(sudoPassword), alive)
		return err
	}
	other := e.who
	other.HostID, other.EndpointID = "h2", "e2"
	if err := try(other); !errors.Is(err, ErrSudoNotAllowed) {
		t.Errorf("a host without the rule: %v", err)
	}
	e.authz.mu.Lock()
	e.authz.deny[rbac.PermUseSudo] = true
	e.authz.mu.Unlock()
	if err := try(e.who); !errors.Is(err, rbac.ErrForbidden) {
		t.Errorf("without use_sudo: %v", err)
	}
	e.authz.mu.Lock()
	e.authz.deny[rbac.PermUseSudo], e.authz.deny[rbac.PermManageWorkspace] = false, true
	e.authz.mu.Unlock()
	if err := e.s.AllowSudo(ctx, "u1", "ws", "h2", true); !errors.Is(err, rbac.ErrForbidden) {
		t.Errorf("the rule without the right: %v", err)
	}
	if _, err := e.s.SudoHosts(ctx, "u1", "ws"); !errors.Is(err, rbac.ErrForbidden) {
		t.Errorf("the list without the right: %v", err)
	}
	e.authz.mu.Lock()
	e.authz.deny[rbac.PermManageWorkspace] = false
	e.authz.mu.Unlock()
	if err := e.s.AllowSudo(ctx, "u1", "other", "h1", true); !errors.Is(err, sshx.ErrNotFound) {
		t.Errorf("a host of another workspace: %v", err)
	}
	if list, err := e.s.SudoHosts(ctx, "u1", "ws"); err != nil || len(list) != 1 || list[0].Name != "web-01" {
		t.Errorf("list %+v, %v", list, err)
	}
	for _, bad := range []string{"", "a\nb", "a\x00b", strings.Repeat("x", sshx.MaxSudoPassword+1)} {
		if _, err := e.s.TurnOnSudo(ctx, e.who, []byte(bad), alive); !errors.Is(err, ErrInput) {
			t.Errorf("%.10q: %v", bad, err)
		}
	}
	if n := len(e.ssh.called(sshx.ToolSudoCheck)); n != 0 {
		t.Fatalf("%d passwords were sent by refused requests", n)
	}

	// Allowed: with the policy "view" it reads, and changes nothing.
	e.on(t)
	o, err := e.s.Overview(ctx, e.who)
	if err != nil || o.Sudo.Left != SudoFor || o.Sudo.Blocked != "" || o.Root != RootNone {
		t.Fatalf("overview %+v, %v", o.Sudo, err)
	}
	if _, err := e.s.Journal(ctx, e.who, JournalQuery{Lines: 10, Priority: 7, Source: "ssh"}); err != nil {
		t.Fatal(err)
	}
	if c := e.ssh.called(sshx.ToolJournal); len(c) != 1 || c[0].pw != sudoPassword || c[0].args[0] != "ssh" {
		t.Errorf("journal calls %+v", c)
	}
	if err := e.s.ChangeUnit(ctx, e.who, "web.service", "restart", Confirm{}); !errors.Is(err, ErrViewOnly) {
		t.Errorf("a change with the policy view: %v", err)
	}
	// Nothing else gets it: neither what needs no root nor another caller.
	_, _ = e.s.Units(ctx, e.who)
	for _, who := range []Caller{{"s2", "u1", "ws", "h1", "e1"}, {"s1", "u2", "ws", "h1", "e1"}, {"s1", "u1", "ws", "h1", "e2"}} {
		if o, err := e.s.Overview(ctx, who); err != nil || o.Sudo.Left != 0 {
			t.Errorf("%+v has sudo: %+v, %v", who, o.Sudo, err)
		}
		_, _ = e.s.Journal(ctx, who, JournalQuery{Lines: 10, Priority: 7})
	}
	e.ssh.mu.Lock()
	defer e.ssh.mu.Unlock()
	for _, c := range e.ssh.calls {
		if c.pw != "" && c.op != sshx.ToolSudoCheck && (c.op != sshx.ToolJournal || c.args[0] != "ssh") {
			t.Errorf("%s got the password", c.op)
		}
	}
}

func TestSudoChanges(t *testing.T) {
	t.Parallel()
	e := sudoEnv(t, ModeChange)
	ctx := t.Context()
	e.ssh.answers[sshx.ToolUnit] = sshx.ToolResult{Output: []byte("Id=web.service\nLoadState=loaded\nActiveState=active\n")}
	if err := e.s.ChangeUnit(ctx, e.who, "web.service", "restart", Confirm{}); !errors.Is(err, ErrNeedsRoot) {
		t.Fatalf("without sudo: %v", err)
	}
	e.on(t)
	if err := e.s.ChangeUnit(ctx, e.who, "web.service", "restart", Confirm{}); err != nil {
		t.Fatal(err)
	}
	if c := e.ssh.called(sshx.ToolUnitChange); len(c) != 1 || c[0].pw != sudoPassword {
		t.Errorf("calls %+v", c)
	}
	if ev := e.events(ActionChange); !strings.Contains(ev[len(ev)-1], `"root":"sudo_password"`) {
		t.Errorf("the event does not name the way to root: %s", ev[len(ev)-1])
	}
	e.s.TurnOffSudo(e.who, false)
	if err := e.s.ChangeUnit(ctx, e.who, "web.service", "restart", Confirm{}); !errors.Is(err, ErrNeedsRoot) {
		t.Errorf("after Turn off: %v", err)
	}
	if ev := e.off(t); !strings.Contains(ev, `"reason":"user"`) {
		t.Errorf("off event %s", ev)
	}
	// The password is in no event, whatever happened.
	rows := ""
	for _, a := range []string{ActionSudo, ActionSudoRule, ActionChange, ActionSession, ActionView, ActionLogs} {
		rows += strings.Join(e.events(a), "\n")
	}
	if strings.Contains(rows, sudoPassword) {
		t.Error("an event holds the password")
	}
}

// TestSudoEnds: a kept password ends with everything it stands on, and its
// bytes are wiped.
func TestSudoEnds(t *testing.T) {
	t.Parallel()
	for why, do := range map[string]func(env, *atomic.Bool){
		"signed_out":       func(e env, _ *atomic.Bool) { e.s.EndSession("s1") },
		"session_ended":    func(_ env, over *atomic.Bool) { over.Store(true) },
		"left_page":        func(e env, _ *atomic.Bool) { e.s.TurnOffSudo(e.who, true) },
		"shutdown":         func(e env, _ *atomic.Bool) { e.s.Close() },
		"policy":           func(e env, _ *atomic.Bool) { _ = e.s.SetPolicy(context.Background(), "u1", "ws", ModeOff) },
		"sudo_not_allowed": func(e env, _ *atomic.Bool) { _ = e.s.AllowSudo(context.Background(), "u1", "ws", "h1", false) },
		"permission_denied": func(e env, _ *atomic.Bool) {
			e.authz.mu.Lock()
			defer e.authz.mu.Unlock()
			e.authz.deny[rbac.PermUseSudo] = true
		},
		"sealed":        func(e env, _ *atomic.Bool) { e.ssh.fail("check", sshx.ErrSealed) },
		"pin_revoked":   func(e env, _ *atomic.Bool) { e.ssh.fail("check", sshx.ErrPinRevoked) },
		"login_changed": func(e env, _ *atomic.Bool) { e.ssh.fail("check", sshx.ErrLoginChanged) },
	} {
		t.Run(why, func(t *testing.T) {
			t.Parallel()
			e := sudoEnv(t, ModeChange)
			var over atomic.Bool
			if _, err := e.s.TurnOnSudo(t.Context(), e.who, []byte(sudoPassword), func(context.Context) bool { return !over.Load() }); err != nil {
				t.Fatal(err)
			}
			g := e.s.grantOf(e.who.key())
			kept := g.password
			do(e, &over)
			if ev := e.off(t); !strings.Contains(ev, `"reason":"`+why+`"`) {
				t.Errorf("event %s", ev)
			}
			if g := e.s.grantOf(e.who.key()); g != nil {
				t.Error("still on")
			}
			g.mu.Lock()
			defer g.mu.Unlock()
			if strings.Trim(string(kept), "\x00") != "" || g.password != nil {
				t.Errorf("not wiped: %q", kept)
			}
		})
	}
}

func TestSudoTime(t *testing.T) {
	t.Parallel()
	e := sudoEnv(t, ModeChange)
	var at atomic.Int64
	e.s.cfg.Now = func() time.Time { return now.Add(time.Duration(at.Load())) }
	e.on(t)
	// Using it does not make it last longer.
	at.Store(int64(SudoFor - time.Second))
	if _, err := e.s.Journal(t.Context(), e.who, JournalQuery{Lines: 10, Priority: 7}); err != nil {
		t.Fatal(err)
	}
	if o, err := e.s.Overview(t.Context(), e.who); err != nil || o.Sudo.Left != time.Second {
		t.Errorf("left %v, %v", o.Sudo.Left, err)
	}
	at.Store(int64(SudoFor))
	if o, err := e.s.Overview(t.Context(), e.who); err != nil || o.Sudo.Left != 0 {
		t.Errorf("after five minutes %v, %v", o.Sudo.Left, err)
	}
	if ev := e.off(t); !strings.Contains(ev, `"reason":"time"`) {
		t.Errorf("event %s", ev)
	}
}

// TestSudoTries: wrong passwords are few enough that no host locks an account.
func TestSudoTries(t *testing.T) {
	t.Parallel()
	e := sudoEnv(t, ModeChange)
	ctx := t.Context()
	var at atomic.Int64
	e.s.cfg.Now = func() time.Time { return now.Add(time.Duration(at.Load())) }
	try := func(pw string, who Caller) error {
		_, err := e.s.TurnOnSudo(ctx, who, []byte(pw), alive)
		return err
	}
	colleague := Caller{"s9", "u9", "ws", "h1", "e1"}
	if err := try("wrong one", e.who); !errors.Is(err, sshx.ErrSudoPassword) {
		t.Fatal(err)
	}
	if err := try("wrong two", colleague); !errors.Is(err, sshx.ErrSudoPassword) {
		t.Fatal(err)
	}
	for _, who := range []Caller{e.who, colleague} {
		if err := try(sudoPassword, who); !errors.Is(err, ErrSudoWait) {
			t.Errorf("a third try: %v", err)
		}
	}
	if o, err := e.s.Overview(ctx, e.who); err != nil || o.Sudo.Blocked != "wait" || o.Sudo.Wait != sudoWindow {
		t.Errorf("state %+v, %v", o.Sudo, err)
	}
	at.Store(int64(sudoWindow))
	if err := try("wrong", e.who); !errors.Is(err, sshx.ErrSudoPassword) {
		t.Fatalf("after the wait: %v", err)
	}
	if err := try(sudoPassword, e.who); err != nil {
		t.Fatal(err)
	}
	if n := len(e.ssh.called(sshx.ToolSudoCheck)); n != 4 {
		t.Errorf("%d tries reached the host, want 4", n)
	}
	// The right one cleared the count; one changed meanwhile on the host fails
	// once, and is not used again.
	e.ssh.mu.Lock()
	e.ssh.password = "changed on the host"
	e.ssh.mu.Unlock()
	if _, err := e.s.Journal(ctx, e.who, JournalQuery{Lines: 10, Priority: 7}); !errors.Is(err, sshx.ErrSudoPassword) {
		t.Errorf("a password that changed: %v", err)
	}
	if ev := e.off(t); !strings.Contains(ev, `"reason":"wrong_password"`) {
		t.Errorf("event %s", ev)
	}
	// A host that counts failures gets one wrong password only.
	e.ssh.fail(sshx.ToolSudoCheck, sshx.ErrSudoCounts)
	if err := try("wrong", e.who); !errors.Is(err, sshx.ErrSudoCounts) {
		t.Fatal(err)
	}
	e.ssh.fail(sshx.ToolSudoCheck, nil)
	if err := try("changed on the host", e.who); !errors.Is(err, ErrSudoWait) {
		t.Errorf("after a counted failure: %v", err)
	}
}

func TestSudoNeedless(t *testing.T) {
	t.Parallel()
	for root, want := range map[string]error{"root": ErrSudoNeedless, "sudo": ErrSudoNeedless, "none\nsudo=no": sshx.ErrSudoDenied} {
		e := sudoEnv(t, ModeChange)
		e.ssh.probe = strings.Replace(e.ssh.probe, "\nsudo=yes", "", 1)
		e.ssh.probe = strings.Replace(e.ssh.probe, "root=none", "root="+root, 1)
		if _, err := e.s.TurnOnSudo(t.Context(), e.who, []byte(sudoPassword), alive); !errors.Is(err, want) {
			t.Errorf("%q: %v", root, err)
		}
		if n := len(e.ssh.called(sshx.ToolSudoCheck)); n != 0 {
			t.Errorf("%q: the password was sent", root)
		}
	}
}

// TestSudoAfterSignOut: a try that ends after the session is over keeps
// nothing.
func TestSudoAfterSignOut(t *testing.T) {
	t.Parallel()
	e := sudoEnv(t, ModeChange)
	if _, err := e.s.Overview(t.Context(), e.who); err != nil {
		t.Fatal(err)
	}
	gate := make(chan struct{})
	e.ssh.mu.Lock()
	e.ssh.gate[sshx.ToolSudoCheck] = gate
	e.ssh.mu.Unlock()
	result := make(chan error, 1)
	go func() {
		_, err := e.s.TurnOnSudo(context.Background(), e.who, []byte(sudoPassword), alive)
		result <- err
	}()
	time.Sleep(20 * time.Millisecond)
	e.s.EndSession("s1")
	close(gate)
	if err := <-result; err == nil {
		t.Error("sudo was turned on for a session that is over")
	}
	if len(e.s.grants) != 0 {
		t.Error("a password is kept")
	}
}

func TestDockerThroughSudo(t *testing.T) {
	t.Parallel()
	e := sudoEnv(t, ModeChange)
	e.ssh.probe = strings.Replace(e.ssh.probe, "docker=sudo", "docker=denied", 1)
	if _, _, err := e.s.Containers(t.Context(), e.who); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("without sudo: %v", err)
	}
	e.on(t)
	e.ssh.answers[sshx.ToolContainers] = sshx.ToolResult{Output: []byte(fmt.Sprintf(`["%s","a","b","Up 1 hour","","",""]`, idA))}
	if list, _, err := e.s.Containers(t.Context(), e.who); err != nil || len(list) != 1 {
		t.Fatalf("with sudo: %v, %v", list, err)
	}
	if c := e.ssh.called(sshx.ToolContainers); c[0].pw != sudoPassword {
		t.Error("Docker was not asked through sudo")
	}
}

// fail sets or clears what a call answers.
func (f *fakeSSH) fail(op sshx.ToolOp, err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err == nil {
		delete(f.errs, op)
		return
	}
	f.errs[op] = err
}

// TestSudoSentOnce: a connection that breaks does not send the password again,
// one that could not begin does, without counting.
func TestSudoSentOnce(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		err   error
		sent  int
		tries int
		want  error
	}{
		"broke":       {sshx.ErrExecRefused, 1, 1, ErrSudoBroke},
		"never began": {sshx.ErrExecNotStarted, 2, 0, sshx.ErrExecRefused},
		"too large":   {sshx.ErrExecTooLarge, 1, 1, sshx.ErrExecTooLarge},
		"not sent":    {fmt.Errorf("%w: %w", sshx.ErrToolNotSent, context.Canceled), 1, 0, context.Canceled},
	} {
		e := sudoEnv(t, ModeChange)
		e.ssh.fail(sshx.ToolSudoCheck, tc.err)
		_, err := e.s.TurnOnSudo(t.Context(), e.who, []byte(sudoPassword), alive)
		if n := len(e.ssh.called(sshx.ToolSudoCheck)); !errors.Is(err, tc.want) || n != tc.sent {
			t.Errorf("%s: %v, sent %d times", name, err, n)
		}
		if tr := e.s.tries["ws\x00h1"]; len(tr.at) != tc.tries || tr.trying {
			t.Errorf("%s: %+v", name, tr)
		}
	}
}

// TestSudoOneAtATime: while one password is with the host no other is sent, and
// what ends sudo ends a try, too.
func TestSudoOneAtATime(t *testing.T) {
	t.Parallel()
	for name, end := range map[string]func(env){
		"turned off": func(e env) { e.s.TurnOffSudo(e.who, true) },
		"locked":     func(e env) { e.s.CloseSession("s1") },
		"policy":     func(e env) { _ = e.s.SetPolicy(context.Background(), "u1", "ws", ModeView) },
	} {
		e := sudoEnv(t, ModeChange)
		if _, err := e.s.Overview(t.Context(), e.who); err != nil {
			t.Fatal(err)
		}
		gate := make(chan struct{})
		e.ssh.mu.Lock()
		e.ssh.gate[sshx.ToolSudoCheck] = gate
		e.ssh.mu.Unlock()
		result := make(chan error, 1)
		go func() {
			_, err := e.s.TurnOnSudo(context.Background(), e.who, []byte(sudoPassword), alive)
			result <- err
		}()
		for {
			e.s.mu.Lock()
			trying := e.s.tries["ws\x00h1"] != nil
			e.s.mu.Unlock()
			if trying {
				break
			}
			time.Sleep(time.Millisecond)
		}
		other := Caller{"s9", "u9", "ws", "h1", "e1"}
		if _, err := e.s.TurnOnSudo(t.Context(), other, []byte("wrong"), alive); !errors.Is(err, ErrSudoTrying) {
			t.Errorf("%s: a second one: %v", name, err)
		}
		end(e)
		close(gate)
		if err := <-result; err == nil {
			t.Errorf("%s: sudo is on", name)
		}
		if e.s.grantOf(e.who.key()) != nil {
			t.Errorf("%s: a password is kept", name)
		}
	}
}

// TestSudoTriesPerLogin: a login that sudo accepts clears its own failures, not
// those of the host's other login.
func TestSudoTriesPerLogin(t *testing.T) {
	t.Parallel()
	e := sudoEnv(t, ModeChange)
	a, b := key{ws: "ws", host: "h1", ep: "e1"}, key{ws: "ws", host: "h1", ep: "e2"}
	fare := func(k key, err error) error {
		try := e.s.begin(k)
		defer e.s.forgetAttempt(try)
		if err := e.s.reserve(try); err != nil {
			return err
		}
		e.s.settle(try, err)
		return nil
	}
	for i, err := range []error{fare(b, sshx.ErrSudoPassword), fare(a, nil), fare(b, sshx.ErrSudoPassword)} {
		if err != nil {
			t.Fatalf("try %d: %v", i, err)
		}
	}
	if err := fare(a, nil); !errors.Is(err, ErrSudoWait) {
		t.Errorf("after two failures of the other login: %v", err)
	}
	e.s.mu.Lock()
	e.s.tries["ws\x00h1"] = &tries{}
	e.s.tried(b, sshx.ErrSudoCounts)
	e.s.tried(a, nil)
	e.s.mu.Unlock()
	if err := fare(b, nil); !errors.Is(err, ErrSudoWait) {
		t.Errorf("a counted failure of the other login: %v", err)
	}
}

// TestSudoCancelledWhileConnecting: what ends sudo before the password was sent
// keeps it from being sent.
func TestSudoCancelledWhileConnecting(t *testing.T) {
	t.Parallel()
	e := sudoEnv(t, ModeChange)
	try := e.s.begin(e.who.key())
	e.s.TurnOffSudo(e.who, true)
	if err := e.s.reserve(try); !errors.Is(err, ErrSudoOff) {
		t.Errorf("a cancelled try begins: %v", err)
	}
	e.s.settle(try, errUnsettled)
	e.s.forgetAttempt(try)
	if len(e.s.attempts) != 0 || e.s.tries["ws\x00h1"] != nil {
		t.Errorf("left behind: %v, %v", e.s.attempts, e.s.tries)
	}
}

// TestSudoAgainAfterStuck: the clean-up after one password waits while the next
// one is being tried.
func TestSudoAgainAfterStuck(t *testing.T) {
	t.Parallel()
	e := sudoEnv(t, ModeChange)
	if _, err := e.s.Overview(t.Context(), e.who); err != nil {
		t.Fatal(err)
	}
	e.s.mu.Lock()
	c := e.s.conns[e.who.key()]
	c.secrets++
	e.s.mu.Unlock()
	try := e.s.begin(e.who.key())
	if err := e.s.reserve(try); err != nil {
		t.Fatal(err)
	}
	e.s.dropStuck(c)
	if ev := strings.Join(e.events(ActionSession), "\n"); strings.Contains(ev, `"reason":"stuck"`) {
		t.Error("the connection of a running try was cut")
	}
	e.s.settle(try, nil)
	e.s.forgetAttempt(try)
	e.s.dropStuck(c)
	if ev := strings.Join(e.events(ActionSession), "\n"); !strings.Contains(ev, `"reason":"stuck"`) {
		t.Error("the connection stays")
	}
}

// TestSudoStuckScript: a script that never ends does not keep its password
// longer than the grant, except where a change runs.
func TestSudoStuckScript(t *testing.T) {
	t.Parallel()
	e := sudoEnv(t, ModeChange)
	e.on(t)
	e.ssh.mu.Lock()
	e.ssh.hold[sshx.ToolJournal] = true
	e.ssh.mu.Unlock()
	if _, err := e.s.Journal(t.Context(), e.who, JournalQuery{Lines: 10, Priority: 7}); err != nil {
		t.Fatal(err)
	}
	e.s.TurnOffSudo(e.who, false)
	for range 400 {
		if strings.Contains(strings.Join(e.events(ActionSession), "\n"), `"reason":"stuck"`) {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Error("the connection stays")
}

// One server entered as two hosts has one count (T197), also when it was
// learned late; another server has its own.
func TestSudoOneServerTwoHosts(t *testing.T) {
	t.Parallel()
	e := sudoEnv(t, ModeChange)
	a := e.who.key()
	b, c := a, a
	b.host, b.ep, c.host, c.ep = "h2", "e2", "h3", "e3"
	e.s.tried(b, sshx.ErrSudoPassword)
	e.s.learn(a, "fp")
	e.s.learn(b, "fp")
	e.s.learn(c, "other")
	if err := e.s.reserve(e.s.begin(a)); err != nil {
		t.Fatal(err)
	}
	if err := e.s.reserve(e.s.begin(b)); !errors.Is(err, ErrSudoTrying) {
		t.Errorf("two passwords at once: %v", err)
	}
	e.s.triesOf(a).trying = false
	e.s.tried(a, sshx.ErrSudoPassword)
	for k, want := range map[key]error{a: ErrSudoWait, b: ErrSudoWait, c: nil} {
		if err := e.s.reserve(e.s.begin(k)); !errors.Is(err, want) {
			t.Errorf("%s: %v, want %v", k.host, err, want)
		}
	}
	if e.s.SudoWait(Caller{Session: b.session, WorkspaceID: b.ws, HostID: b.host, EndpointID: b.ep}) == 0 {
		t.Error("the page does not say how long")
	}
	// A host with two endpoints, each another server: neither count grows by
	// looking from one to the other.
	d, f := a, a
	d.host, d.ep, f.host, f.ep = "h4", "e4", "h4", "e5"
	for range 20 {
		e.s.learn(d, "four")
		e.s.learn(f, "five")
	}
	e.s.tried(d, sshx.ErrSudoPassword)
	for range 20 {
		e.s.learn(d, "four")
		e.s.learn(f, "five")
	}
	if n, m := len(e.s.triesOf(d).at), len(e.s.triesOf(f).at); n != 1 || m != 0 {
		t.Errorf("one failure became %d and %d", n, m)
	}
}
