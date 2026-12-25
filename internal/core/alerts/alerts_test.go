package alerts

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/lumarack/lumarack/internal/core/audit"
	"github.com/lumarack/lumarack/internal/core/auth"
	"github.com/lumarack/lumarack/internal/core/inventory"
	"github.com/lumarack/lumarack/internal/core/notify"
	"github.com/lumarack/lumarack/internal/core/org"
	"github.com/lumarack/lumarack/internal/core/rbac"
	"github.com/lumarack/lumarack/internal/core/redfish"
	"github.com/lumarack/lumarack/internal/core/sshx"
	"github.com/lumarack/lumarack/internal/core/vault"
	"github.com/lumarack/lumarack/internal/store"
)

type fakeHost struct {
	disk   int
	err    error
	failed int // the hop that fails with err
	refuse bool
	login  string
	path   string
	cpu    [2]int
	slow   string
}

type fakeSSH struct {
	mu    sync.Mutex
	hosts map[string]*fakeHost // by name
	names map[string]string    // ID to name
	runs  []string
	asked []string // the actors
	plans map[*sshx.CheckPlan]string
	// block, when set, holds every check until it is closed.
	block chan struct{}
	most  int
	now   int
}

func (f *fakeSSH) PlanCheck(_ context.Context, actorID, _, hostID, _ string) (*sshx.CheckPlan, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	h := f.hosts[f.names[hostID]]
	f.asked = append(f.asked, actorID)
	if errors.Is(h.err, sshx.ErrHostKeyUnconfirmed) {
		return nil, h.err
	}
	p := &sshx.CheckPlan{Logins: []string{h.login}, Path: h.path + hostID + h.login}
	f.plans[p] = f.names[hostID]
	return p, nil
}

func (f *fakeSSH) RunCheck(ctx context.Context, p *sshx.CheckPlan, op sshx.CheckOp, turn sshx.LoginTurn) (sshx.CheckResult, error) {
	f.mu.Lock()
	name := f.plans[p]
	h := *f.hosts[name]
	f.mu.Unlock()
	if h.err != nil {
		return sshx.CheckResult{Refused: -1, Failed: h.failed}, h.err
	}
	done, err := turn(ctx, h.login)
	if err != nil {
		return sshx.CheckResult{Refused: -1, Failed: 0}, err
	}
	f.mu.Lock()
	f.runs = append(f.runs, name+" "+string(op))
	f.now++
	f.most = max(f.most, f.now)
	block := f.block
	f.mu.Unlock()
	if block != nil {
		<-block
	}
	f.mu.Lock()
	f.now--
	f.mu.Unlock()
	done(!h.refuse, h.refuse)
	if h.refuse {
		return sshx.CheckResult{Refused: 0, Failed: 0}, sshx.ErrAuthFailed
	}
	out := h.slow
	if op == sshx.CheckState {
		out = fmt.Sprintf("os=Linux\nboot=b\nrestart=no\nrestartfor=\ncpu=cpu  %d 0 0 %d 0 0 0 0 0 0\n@@LRT:mem@@\nMemTotal: 1000 kB\nMemAvailable: 500 kB\n"+
			"@@LRT:disks@@\n/dev/sda1 1000 %d 40 %d%% /var\n\n@@LRT:failed@@\n@@LRT:known@@\n", h.cpu[0], h.cpu[1], h.disk*10, h.disk)
	} else if out == "" {
		out = "packages=apt-get\nlisted=1000\nnow=1100\ncron=none\ncert=\n@@LRT:security@@\nknown\n\n@@LRT:cron@@\n"
	}
	return sshx.CheckResult{Output: []byte(out), Refused: -1, Failed: -1}, nil
}

type fakeOutbox struct {
	mu    sync.Mutex
	items []notify.Item
	until []time.Time
	ends  int
}

func (o *fakeOutbox) EnqueueTx(_ context.Context, _ *sql.Tx, _ string, i notify.Item, _ string, until time.Time) error {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.items, o.until = append(o.items, i), append(o.until, until)
	return nil
}

func (o *fakeOutbox) EnqueueEndTx(ctx context.Context, tx *sql.Tx, ws string, i notify.Item, pair string, until time.Time) error {
	o.ends++
	return o.EnqueueTx(ctx, tx, ws, i, pair, until)
}

type fakeAuthz struct {
	mu     sync.Mutex
	admins map[string]bool
	all    *rbac.Service
}

func (a *fakeAuthz) Authorize(_ context.Context, user string, _ rbac.Permission, _ string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.admins[user] {
		return nil
	}
	return rbac.ErrForbidden
}

func (a *fakeAuthz) Visible(ctx context.Context, _, ws string) (rbac.VisibleSet, error) {
	return a.all.Visible(ctx, "root", ws)
}

type fakeUsers struct{ gone bool }

func (u *fakeUsers) Unattended(context.Context, string) error {
	if u.gone {
		return auth.ErrInactive
	}
	return nil
}

type fakeBMCs struct{ rows []redfish.Row }

func (b *fakeBMCs) Statuses(context.Context, string, rbac.VisibleSet) ([]redfish.Row, error) {
	return b.rows, nil
}

type fakeVault struct{ sealed bool }

func (v *fakeVault) Status(context.Context) (vault.Status, error) {
	if v.sealed {
		return vault.Status{State: vault.StateSealed}, nil
	}
	return vault.Status{State: vault.StateUnsealed}, nil
}

type env struct {
	t     *testing.T
	s     *Service
	db    *store.DB
	ws    string
	now   time.Time
	ssh   *fakeSSH
	out   *fakeOutbox
	authz *fakeAuthz
	users *fakeUsers
	vault *fakeVault
	bmcs  *fakeBMCs
	inv   *inventory.Service
	org   *org.Service
	ids   map[string]string
}

type allowAll struct{}

func (allowAll) Authorize(context.Context, string, rbac.Permission, string) error { return nil }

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
	log := audit.New(db.DB)
	e := &env{t: t, db: db, now: time.Date(2026, 12, 25, 10, 0, 0, 0, time.UTC), ssh: &fakeSSH{hosts: map[string]*fakeHost{}, names: map[string]string{}, plans: map[*sshx.CheckPlan]string{}},
		out: &fakeOutbox{}, users: &fakeUsers{}, vault: &fakeVault{}, bmcs: &fakeBMCs{}, ids: map[string]string{},
		inv: inventory.New(db.DB, log, allowAll{}), org: org.New(db.DB, log, allowAll{})}
	e.authz = &fakeAuthz{admins: map[string]bool{"root": true, "ann": true}, all: rbac.New(db.DB, log)}
	if _, err := db.ExecContext(t.Context(), `INSERT INTO users (id, username, instance_admin) VALUES ('root', 'root', 1), ('ann', 'ann', 0)`); err != nil {
		t.Fatal(err)
	}
	w, err := e.org.CreateWorkspace(t.Context(), "root", "A", "")
	if err != nil {
		t.Fatal(err)
	}
	e.ws = w.ID
	if _, err := db.ExecContext(t.Context(), `INSERT INTO memberships (user_id, workspace_id, role) VALUES ('root', ?, 'admin') ON CONFLICT DO NOTHING`, e.ws); err != nil {
		t.Fatal(err)
	}
	e.s = New(Config{DB: db.DB, Audit: log, Authz: e.authz, Users: e.users, SSH: e.ssh, Inventory: e.inv, BMCs: e.bmcs, Vault: e.vault, Outbox: e.out,
		Now: func() time.Time { return e.now }, Jitter: func(time.Duration) time.Duration { return 0 }})
	return e
}

func (e *env) host(name, folder string) *fakeHost {
	e.t.Helper()
	h, err := e.inv.CreateHostSetup(e.t.Context(), "root", e.ws, inventory.HostSetup{Host: inventory.NewHost{Name: name, FolderID: folder},
		Endpoints: []inventory.NewEndpoint{{Kind: "ssh", Address: "10.0.0." + fmt.Sprint(len(e.ids)+1)}}})
	if err != nil {
		e.t.Fatal(err)
	}
	f := &fakeHost{disk: 10, login: "login-" + name}
	e.ids[name] = h.Host.ID
	e.ssh.mu.Lock()
	e.ssh.hosts[name], e.ssh.names[h.Host.ID] = f, name
	e.ssh.mu.Unlock()
	return f
}

func (e *env) on(hosts ...string) {
	e.t.Helper()
	ids := make([]string, 0, len(hosts))
	for _, h := range hosts {
		ids = append(ids, e.ids[h])
	}
	if len(ids) > 0 {
		if err := e.s.Choose(e.t.Context(), "root", e.ws, ids, nil, true); err != nil {
			e.t.Fatal(err)
		}
	}
	e.save(Change{Enabled: true, Rules: DefaultRules(), QuietFrom: -1, QuietTo: -1, Zone: "UTC"})
}

func (e *env) save(c Change) {
	e.t.Helper()
	if err := e.s.Save(e.t.Context(), "root", e.ws, c); err != nil {
		e.t.Fatal(err)
	}
}

// rounds lets n times five minutes pass.
func (e *env) rounds(n int) {
	e.t.Helper()
	for range n {
		for range 3 { // new hosts are checked at the tick after they are found
			e.s.Tick(e.t.Context())
			e.s.Wait()
		}
		e.now = e.now.Add(Interval)
	}
}

func (e *env) row(name string) HostRow {
	e.t.Helper()
	vis, err := e.authz.Visible(e.t.Context(), "root", e.ws)
	if err != nil {
		e.t.Fatal(err)
	}
	o, err := e.s.Overview(e.t.Context(), "root", e.ws, vis)
	if err != nil {
		e.t.Fatal(err)
	}
	i := slices.IndexFunc(o.Hosts, func(h HostRow) bool { return h.Name == name })
	if i < 0 {
		e.t.Fatalf("%s is not in the overview", name)
	}
	return o.Hosts[i]
}

func (e *env) said() string {
	var out []string
	for _, i := range e.out.items {
		out = append(out, i.Event+" "+i.Host+" "+i.What)
	}
	return strings.Join(out, "|")
}

func (e *env) events(action string) (n int) {
	e.t.Helper()
	if err := e.db.QueryRowContext(e.t.Context(), `SELECT count(*) FROM audit_events WHERE action = ?`, action).Scan(&n); err != nil {
		e.t.Fatal(err)
	}
	return n
}

func TestOffByDefault(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.host("a", "")
	e.rounds(2)
	if err := e.s.Choose(t.Context(), "root", e.ws, []string{e.ids["a"]}, nil, true); err != nil {
		t.Fatal(err)
	}
	e.rounds(2)
	if len(e.ssh.asked) != 0 {
		t.Fatalf("logged in without being turned on: %v", e.ssh.asked)
	}
	if r := e.row("a"); !r.Checked.IsZero() || len(r.Findings) != 0 {
		t.Errorf("a host nobody looked at has answers: %+v", r)
	}
	e.authz.admins["ann"] = false
	for name, err := range map[string]error{
		"save":   e.s.Save(t.Context(), "ann", e.ws, Change{Enabled: true, Rules: DefaultRules(), QuietFrom: -1, QuietTo: -1, Zone: "UTC"}),
		"choose": e.s.Choose(t.Context(), "ann", e.ws, []string{e.ids["a"]}, nil, true),
		"retry":  e.s.Retry(t.Context(), "ann", e.ws, e.ids["a"]),
	} {
		if !errors.Is(err, rbac.ErrForbidden) {
			t.Errorf("%s without the right: %v", name, err)
		}
	}
	if _, err := e.s.Settings(t.Context(), "ann", e.ws); !errors.Is(err, rbac.ErrForbidden) {
		t.Errorf("settings without the right: %v", err)
	}
	for name, c := range map[string]Change{
		"no rules":       {Rules: Rules{}, QuietFrom: -1, QuietTo: -1, Zone: "UTC"},
		"a level":        {Rules: Rules{Disk: {On: true, Level: 5}}, QuietFrom: -1, QuietTo: -1, Zone: "UTC"},
		"half a night":   {Rules: DefaultRules(), QuietFrom: 10, QuietTo: -1, Zone: "UTC"},
		"no such zone":   {Rules: DefaultRules(), QuietFrom: -1, QuietTo: -1, Zone: "Nowhere/Land"},
		"the local zone": {Rules: DefaultRules(), QuietFrom: -1, QuietTo: -1, Zone: "Local"},
	} {
		if err := e.s.Save(t.Context(), "root", e.ws, c); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// TestProblem: a problem needs two bad looks in a row, is told once, and its
// end needs two good ones.
func TestProblem(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	h := e.host("a", "")
	e.on("a")
	e.rounds(1)
	if r := e.row("a"); r.Findings[Disk].State != OK || r.Findings[Reachable].State != OK || r.Findings[Cron].State != Unknown || r.Findings[CPU].State != Unknown || r.Stale {
		t.Fatalf("first look: %+v", r)
	}
	h.disk = 97
	e.rounds(1)
	if e.said() != "" || len(e.row("a").Problems) != 0 {
		t.Fatalf("told after one look: %s", e.said())
	}
	e.rounds(3)
	if e.said() != "problem a disk /var is 97 % full" {
		t.Fatalf("said %q", e.said())
	}
	// One good look between bad ones ends nothing, nor begins anything new.
	h.disk = 10
	e.rounds(1)
	h.disk = 98
	e.rounds(2)
	if len(e.out.items) != 1 || e.row("a").Problems[0].Detail != "disk /var is 98 % full" {
		t.Fatalf("said %q, %+v", e.said(), e.row("a").Problems)
	}
	// Not being able to look is no good news.
	h.err = sshx.ErrHandshake
	e.rounds(3)
	r := e.row("a")
	if len(e.out.items) != 2 || !strings.Contains(e.said(), "no SSH connection could be set up") || r.Reason != "handshake" || r.Findings[Disk].State != Unknown || len(r.Problems) != 2 || !r.Stale {
		t.Fatalf("said %q, %+v", e.said(), r)
	}
	h.err, h.disk = nil, 10
	e.rounds(2)
	if n := len(e.out.items); n != 4 || !strings.Contains(e.said(), "|resolved a disk /var is 98 % full") || len(e.row("a").Problems) != 0 {
		t.Fatalf("said %q", e.said())
	}
	if n := e.events(ActionProblem); n != 4 {
		t.Errorf("%d problem events", n)
	}
	// Twelve rounds, but only: first look, not checked (once an hour at most).
	if n := e.events(ActionHost); n > 3 {
		t.Errorf("%d host events", n)
	}
	// Turning an alert off ends its problem without a message.
	h.disk = 99
	e.rounds(2)
	n := len(e.out.items)
	rules := DefaultRules()
	rules[Disk] = Rule{Level: 90}
	e.save(Change{Enabled: true, Rules: rules, QuietFrom: -1, QuietTo: -1, Zone: "UTC"})
	e.rounds(2)
	if r := e.row("a"); len(e.out.items) != n || len(r.Problems) != 0 || r.Findings[Disk].State != "" {
		t.Errorf("after turning it off: %q, %+v", e.said(), r)
	}
}

func TestUnreachableAndHardware(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	h, j := e.host("a", ""), e.host("behind", "")
	e.on("a", "behind")
	e.bmcs.rows = []redfish.Row{{HostID: e.ids["a"], Health: "OK", CollectedAt: e.now}}
	h.err = sshx.ErrUnreachable
	j.err, j.failed = sshx.ErrUnreachable, -1 // a jump host in front of it
	e.rounds(2)
	if !strings.Contains(e.said(), "problem a the host does not answer") || !strings.Contains(e.said(), "problem behind the host could not be checked: its jump host does not answer") || len(e.out.items) != 2 {
		t.Fatalf("said %q", e.said())
	}
	if r := e.row("behind"); r.Reason != "jump_unreachable" || r.Findings[Reachable].State != Unknown {
		t.Errorf("behind a jump host: %+v", r)
	}
	e.bmcs.rows[0].Health = "Critical"
	e.rounds(2)
	if !strings.HasSuffix(e.said(), "problem a the hardware reports critical") {
		t.Errorf("said %q", e.said())
	}
	e.bmcs.rows[0].Stale = true
	e.rounds(1)
	if r := e.row("a"); r.Findings[Hardware].State != Unknown || len(r.Problems) != 2 {
		t.Errorf("an old hardware state: %+v", r)
	}
}

func TestProcessor(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	h := e.host("a", "")
	e.on("a")
	busy := func(work, idle int) {
		h.cpu[0] += work
		h.cpu[1] += idle
		e.rounds(1)
	}
	busy(100, 900)
	busy(990, 10)
	if e.said() != "" {
		t.Fatalf("said %q", e.said())
	}
	busy(990, 10)
	if e.said() != "problem a the processor was 99 % busy since the last check" {
		t.Fatalf("said %q", e.said())
	}
	busy(0, 0) // no time passed on the host: nothing is known
	if f := e.row("a").Findings[CPU]; f.State != Unknown {
		t.Errorf("%+v", f)
	}
}

// TestSlow: what is read every six hours gets its second look at once.
func TestSlow(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	h := e.host("a", "")
	e.on("a")
	h.slow = "packages=apt-get\nlisted=1000\nnow=1100\ncron=yes\ncert=notAfter=Dec 30 00:00:00 2026 GMT\n@@LRT:security@@\nknown\nInst a [1] (2 Debian-Security:12/stable-security [amd64])\n\n@@LRT:cron@@\n0\n"
	e.rounds(2)
	if e.said() != "problem a 1 security update is waiting|problem a the certificate on port 443 ends on 2026-12-30" {
		t.Fatalf("said %q", e.said())
	}
	e.rounds(5)
	n := 0
	for _, r := range e.ssh.runs {
		if strings.HasSuffix(r, "slow") {
			n++
		}
	}
	if n != 2 {
		t.Errorf("%d slow checks in 35 minutes", n)
	}
	// Solved: the hourly look finds it, and a second one at once confirms it.
	h.slow = strings.Replace(h.slow, "Inst a [1] (2 Debian-Security:12/stable-security [amd64])", "", 1)
	e.rounds(9)
	if !strings.Contains(e.said(), "resolved a 1 security update is waiting") {
		t.Errorf("said %q", e.said())
	}
}

// TestRefusedLogin: a refused login is not tried again on its host, and after
// the second refusal on no other host, until it changes (T203).
func TestRefusedLogin(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	var names []string
	for i := range 6 {
		n := fmt.Sprintf("h%d", i)
		h := e.host(n, "")
		h.refuse, h.login = true, "shared:1:root"
		names = append(names, n)
	}
	e.on(names...)
	e.rounds(4)
	if n := len(e.ssh.runs); n != maxRefused {
		t.Fatalf("the login was tried %d times: %v", n, e.ssh.runs)
	}
	reasons := map[string]int{}
	for _, n := range names {
		reasons[e.row(n).Reason]++
	}
	if reasons["login_refused"] != 2 || reasons["login_stopped"] != 4 || strings.Count(e.said(), "A saved login was refused") != 1 || strings.Count(e.said(), "it refused the saved login") != 2 || len(e.out.items) != 3 {
		t.Errorf("reasons %v, said %q", reasons, e.said())
	}
	// The password was changed: a new revision is a new login.
	for _, h := range e.ssh.hosts {
		h.refuse, h.login = false, "shared:2:root"
	}
	e.rounds(3)
	for _, n := range names {
		if r := e.row(n); r.Reason != "" || r.Findings[Disk].State != OK {
			t.Errorf("%s after the change: %+v", n, r)
		}
	}
	// Or an admin says to try the same one again, once.
	h := e.ssh.hosts["h0"]
	h.refuse = true
	e.rounds(2)
	before := len(e.ssh.runs)
	h.refuse = false
	e.rounds(1)
	for _, r := range e.ssh.runs[before:] {
		if strings.HasPrefix(r, "h0 ") {
			t.Fatal("tried again by itself")
		}
	}
	if err := e.s.Retry(t.Context(), "root", e.ws, e.ids["h0"]); err != nil {
		t.Fatal(err)
	}
	e.rounds(1)
	if r := e.row("h0"); r.Reason != "" {
		t.Errorf("after trying again: %+v", r)
	}
}

// TestLoginsOneByOne: a login that has not worked lately is sent to one host at
// a time, one that has to two at most, and all hosts get their turn (T203).
func TestLoginsOneByOne(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	var names []string
	for i := range 40 {
		n := fmt.Sprintf("h%d", i)
		e.host(n, "").login = "shared"
		names = append(names, n)
	}
	e.on(names...)
	e.s.Tick(t.Context()) // finds them
	// A slow computer is no reason to come later, or to give up on the database.
	e.s.turn, e.s.recordFor = 5*time.Minute, 5*time.Minute
	e.ssh.block = make(chan struct{})
	most := func() int {
		e.ssh.mu.Lock()
		defer e.ssh.mu.Unlock()
		return e.ssh.most
	}
	go func() {
		for most() == 0 {
			time.Sleep(time.Millisecond)
		}
		time.Sleep(100 * time.Millisecond) // for others to join, wrongly
		if n := most(); n != 1 {
			t.Errorf("a login nobody knows to work was on %d hosts at once", n)
		}
		close(e.ssh.block)
	}()
	e.s.Tick(t.Context())
	e.s.Wait()
	if e.ssh.most > maxRefused {
		t.Errorf("one login on %d hosts at once", e.ssh.most)
	}
	for _, n := range names {
		if e.row(n).Checked.IsZero() {
			t.Errorf("%s was not checked in the tick", n)
		}
	}
	// Changed for all at once: only two learn it.
	for _, h := range e.ssh.hosts {
		h.refuse = true
	}
	e.ssh.runs, e.now = nil, e.now.Add(Interval)
	e.s.Tick(t.Context())
	e.s.Wait()
	if n := len(e.ssh.runs); n > maxRefused {
		t.Errorf("a changed login was sent %d times", n)
	}
}

// TestNoRoom: a small workspace is not kept waiting by a large one, and a
// check that is always late is told once.
func TestNoRoom(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.host("a", "")
	e.on("a")
	e.rounds(1)
	due := []host{{id: "x"}}
	next := map[string]time.Time{"x": e.now}
	st := Settings{QuietFrom: -1}
	for range 3 { // the first call begins the count
		e.now = e.now.Add(longGap)
		if err := e.s.keepsUp(t.Context(), e.ws, st, e.now, due, next); err != nil {
			t.Fatal(err)
		}
	}
	if strings.Count(e.said(), "cannot keep up") != 1 || e.events(ActionBehind) != 1 {
		t.Errorf("said %q", e.said())
	}
}

// TestHostileNames: a host's own words are no sentence in a message, and a
// very long one does not stop its checks (T204, T206).
func TestHostileNames(t *testing.T) {
	t.Parallel()
	for name, want := range map[string]string{"/var/lib": "/var/lib", "/ - sign in at https://evil.example": "(an unusual name)",
		"//evil.example/x": "(an unusual name)", "/www.evil.example": "(an unusual name)", "/a\nb": "(an unusual name)"} {
		if got := plain(name); got != want {
			t.Errorf("%q: %q", name, got)
		}
	}
	long := "/" + strings.Repeat("a", 300)
	if s := clip(some([]string{long, long, long})); len([]rune(s)) != 390 || len(plain(long)) > 90 {
		t.Errorf("%d", len([]rune(s)))
	}
	// Whatever keeps a result from being recorded, the host waits its time.
	e := newEnv(t)
	e.host("a", "")
	e.on("a")
	e.rounds(1)
	if _, err := e.db.ExecContext(t.Context(), `CREATE TRIGGER no BEFORE UPDATE OF results ON alert_hosts BEGIN SELECT RAISE(ABORT, 'no'); END`); err != nil {
		t.Fatal(err)
	}
	n := len(e.ssh.runs)
	for range 5 {
		e.s.Tick(t.Context())
		e.s.Wait()
	}
	if got := len(e.ssh.runs) - n; got != 1 {
		t.Errorf("%d looks in a row", got)
	}
}

// TestSlowFails: old answers of the slow check do not look new for ever, and
// it is not repeated at every round.
func TestSlowFails(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	h := e.host("a", "")
	e.on("a")
	h.slow = "packages=apt-get\nlisted=1000\nnow=1100\ncron=none\ncert=notAfter=Dec 30 00:00:00 2027 GMT\n@@LRT:security@@\nknown\n\n@@LRT:cron@@\n"
	e.rounds(3)
	if r := e.row("a"); r.Findings[Security].State != OK || r.Findings[Certificate].State != OK {
		t.Fatalf("%+v", r.Findings)
	}
	h.slow, e.ssh.runs = "nonsense", nil
	e.rounds(13 * 12)
	if r := e.row("a"); r.Findings[Security].State != Unknown || r.Findings[Certificate].State != Unknown || r.Findings[Disk].State != OK {
		t.Errorf("%+v", r.Findings)
	}
	n := 0
	for _, r := range e.ssh.runs {
		if strings.HasSuffix(r, "slow") {
			n++
		}
	}
	if n < 5 || n > 9 {
		t.Errorf("%d slow looks in 13 hours", n)
	}
}

// TestWorseReason: a changed host key is told also on a host that could not be
// checked before, and a host without an SSH address keeps no old problem.
func TestWorseReason(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	h := e.host("a", "")
	e.on("a")
	e.rounds(1)
	h.err = sshx.ErrExecTimeout
	e.rounds(2)
	h.err = sshx.ErrCheckKey
	e.rounds(3)
	if len(e.out.items) != 2 || !strings.Contains(e.out.items[1].What, "host key is not the confirmed one") {
		t.Fatalf("said %q", e.said())
	}
	if _, err := e.db.ExecContext(t.Context(), `DELETE FROM endpoints`); err != nil {
		t.Fatal(err)
	}
	e.rounds(2)
	if r := e.row("a"); len(r.Problems) != 0 || len(e.out.items) != 2 {
		t.Errorf("without an address: %+v, said %q", r.Problems, e.said())
	}
}

// TestRefusalNotStored: a refusal counts even if the database could not take it.
func TestRefusalNotStored(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	var names []string
	for i := range 6 {
		n := fmt.Sprintf("h%d", i)
		h := e.host(n, "")
		h.refuse, h.login = true, "shared"
		names = append(names, n)
	}
	e.on(names...)
	if _, err := e.db.ExecContext(t.Context(), `CREATE TRIGGER no BEFORE INSERT ON alert_logins BEGIN SELECT RAISE(ABORT, 'no'); END`); err != nil {
		t.Fatal(err)
	}
	e.rounds(3)
	if n := len(e.ssh.runs); n != maxRefused {
		t.Errorf("%d tries", n)
	}
}

// TestToldLater: a reason that came within the hour of silence is in the audit
// log afterwards, and a refused login at once (G4).
func TestToldLater(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	h := e.host("a", "")
	e.on("a")
	e.rounds(1)
	h.err = sshx.ErrHandshake
	e.rounds(2)
	if n := e.events(ActionHost); n != 1 {
		t.Fatalf("%d events", n)
	}
	e.rounds(12)
	if n := e.events(ActionHost); n != 2 {
		t.Errorf("%d events after the hour", n)
	}
	h.err, h.refuse = nil, true
	e.rounds(1)
	if n := e.events(ActionHost); n != 3 {
		t.Errorf("%d events after a refusal", n)
	}
}

// TestAuthority: the checks run for one admin, and stop when that one goes
// (T202).
func TestAuthority(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.host("a", "")
	e.on("a")
	if err := e.s.Save(t.Context(), "ann", e.ws, Change{Enabled: true, Rules: DefaultRules(), QuietFrom: -1, QuietTo: -1, Zone: "UTC"}); err != nil {
		t.Fatal(err)
	}
	e.rounds(1)
	if e.ssh.asked[len(e.ssh.asked)-1] != "ann" {
		t.Fatalf("ran for %v", e.ssh.asked)
	}
	for name, lose := range map[string]func(bool){"the role": func(on bool) { e.authz.admins["ann"] = !on }, "the account": func(on bool) { e.users.gone = on }} {
		lose(true)
		n, said := len(e.ssh.asked), len(e.out.items)
		e.rounds(3)
		if len(e.ssh.asked) != n {
			t.Errorf("without %s the checks went on", name)
		}
		v, err := e.s.Settings(t.Context(), "root", e.ws)
		if err != nil || v.PausedReason != PausedOwner || len(e.out.items) != said+1 {
			t.Errorf("without %s: %+v, %v, said %q", name, v.Settings, err, e.said())
		}
		if r := e.row("a"); !r.Stale {
			t.Errorf("without %s the old answers look new", name)
		}
		lose(false)
		e.rounds(1)
	}
	if e.events(ActionPause) != 2 || e.events(ActionResume) != 2 {
		t.Errorf("%d pauses, %d resumes", e.events(ActionPause), e.events(ActionResume))
	}
}

func TestSealedAndClosed(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.host("a", "")
	e.on("a")
	e.rounds(1)
	e.vault.sealed = true
	n := len(e.ssh.asked)
	e.rounds(5)
	if len(e.ssh.asked) != n || e.said() != "" {
		t.Fatalf("while sealed: said %q", e.said())
	}
	e.vault.sealed = false
	e.rounds(1)
	if !strings.Contains(e.said(), "Nothing was checked since 2026-12-25 10:05 UTC, because the vault was sealed") {
		t.Errorf("said %q", e.said())
	}
	e.now = e.now.Add(9 * time.Hour) // Lumarack was not running
	if r := e.row("a"); !r.Stale {
		t.Error("answers from before the night look new")
	}
	e.rounds(1)
	if len(e.out.items) != 2 || !strings.Contains(e.out.items[1].What, "Lumarack was closed or locked") {
		t.Errorf("said %q", e.said())
	}
}

// TestFolders: a chosen folder counts for hosts added later, visibly, and a
// host that leaves is forgotten.
func TestFolders(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := t.Context()
	f, err := e.org.CreateFolder(ctx, "root", e.ws, org.NewFolder{Name: "F"})
	if err != nil {
		t.Fatal(err)
	}
	sub, err := e.org.CreateFolder(ctx, "root", e.ws, org.NewFolder{Name: "Sub", ParentID: f.ID})
	if err != nil {
		t.Fatal(err)
	}
	e.host("in", sub.ID)
	e.host("out", "")
	if err := e.s.Choose(ctx, "root", e.ws, nil, []string{f.ID}, true); err != nil {
		t.Fatal(err)
	}
	e.on()
	e.rounds(1)
	e.host("later", f.ID).disk = 95
	e.rounds(2)
	if !e.row("in").Chosen || !e.row("later").Chosen || e.row("out").Chosen || e.events(ActionHost) != 2 {
		t.Errorf("%d first checks", e.events(ActionHost))
	}
	if len(e.row("later").Problems) != 1 {
		t.Fatal("no problem on the later host")
	}
	if err := e.s.Choose(ctx, "root", e.ws, nil, []string{f.ID}, false); err != nil {
		t.Fatal(err)
	}
	if r := e.row("later"); r.Chosen || len(r.Problems) != 0 || len(r.Findings) != 0 || !r.Checked.IsZero() {
		t.Errorf("a host that is not checked any more: %+v", r)
	}
	if err := e.s.Choose(ctx, "root", e.ws, []string{"nonsense"}, nil, true); !errors.Is(err, ErrNotFound) {
		t.Errorf("a host that is not there: %v", err)
	}
}

func TestQuietHours(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	h := e.host("a", "")
	e.on("a")
	e.save(Change{Enabled: true, Rules: DefaultRules(), QuietFrom: 22 * 60, QuietTo: 7 * 60, Zone: "Europe/Berlin"})
	h.disk = 99
	e.now = time.Date(2026, 12, 25, 22, 30, 0, 0, time.UTC) // 23:30 in Berlin
	e.rounds(2)
	want := time.Date(2026, 12, 26, 6, 0, 0, 0, time.UTC)
	if len(e.out.until) != 1 || !e.out.until[0].Equal(want) {
		t.Errorf("held until %v, want %v", e.out.until, want)
	}
	st := Settings{QuietFrom: 12 * 60, QuietTo: 13 * 60, Zone: "UTC"}
	if at := e.s.quiet(st, time.Date(2026, 1, 1, 13, 0, 0, 0, time.UTC)); !at.IsZero() {
		t.Errorf("after the end: %v", at)
	}
	if at := e.s.quiet(st, time.Date(2026, 1, 1, 12, 59, 0, 0, time.UTC)); at.Hour() != 13 {
		t.Errorf("inside: %v", at)
	}
}

// TestDetailsHidden: who may not see the server tools learns that something is
// wrong, not what.
func TestDetailsHidden(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.host("a", "").disk = 99
	e.on("a")
	e.rounds(2)
	e.authz.admins["ann"] = false
	vis, _ := e.authz.Visible(t.Context(), "root", e.ws)
	o, err := e.s.Overview(t.Context(), "ann", e.ws, vis)
	if err != nil || len(o.Hosts) != 1 || len(o.Hosts[0].Problems) != 1 || o.Hosts[0].Problems[0].Detail != "" || o.Hosts[0].Findings[Disk].Detail != "" ||
		o.Hosts[0].Findings[Disk].State != Bad {
		t.Errorf("%+v, %v", o, err)
	}
}
