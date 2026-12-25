package servertools

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/lumarack/lumarack/internal/core/audit"
	"github.com/lumarack/lumarack/internal/core/rbac"
	"github.com/lumarack/lumarack/internal/core/sshx"
)

// Audit actions of sudo.
const (
	// ActionSudo records turning sudo on, off, and a refused password.
	ActionSudo = "tools.sudo"
	// ActionSudoRule records which hosts allow it.
	ActionSudoRule = "tools.sudo_rule"
)

// Bounds of sudo (T195, T196).
const (
	// SudoFor is how long a password is kept, from its entry on.
	SudoFor = 5 * time.Minute
	// sudoWatch is how often a kept password's rights are checked again.
	sudoWatch = 3 * time.Second
	// sudoGrace is how long a script may take to end after its password did.
	sudoGrace = 5 * time.Second
	// sudoWindow and maxSudoTries: so many wrong passwords for one host in
	// that time, whoever typed them, and no other is sent. Common systems lock
	// an account at the third failure in 15 minutes.
	sudoWindow   = 15 * time.Minute
	maxSudoTries = 2
	maxSudoHosts = 10_000
)

// Errors of sudo.
var (
	// ErrSudoNotAllowed: no workspace admin allows it for the host.
	ErrSudoNotAllowed = errors.New("sudo is not allowed for this host")
	// ErrSudoOff: a password was needed and none is kept.
	ErrSudoOff = errors.New("sudo is off")
	// ErrSudoWait: too many wrong passwords for the host.
	ErrSudoWait = errors.New("too many wrong sudo passwords for this host")
	// ErrSudoTrying: another password is being tried on the host right now.
	ErrSudoTrying = errors.New("a sudo password is being tried on this host")
	// ErrSudoBroke: the connection broke while the password was tried. It is
	// not sent again by itself.
	ErrSudoBroke = errors.New("the connection broke while sudo was asked")
	// ErrSudoNeedless: the login has root without a password.
	ErrSudoNeedless = errors.New("the login needs no sudo password")

	errUnsettled = errors.New("the end of a sudo try is not known")
)

// grant is a sudo password kept for one login session on one endpoint (T195).
type grant struct {
	key   key
	conn  *conn // whose address and login it was typed for
	until time.Time
	stop  chan struct{}
	// use lets one script at a time run with it, so that a password that
	// stopped working fails once, not once for every script under way.
	use chan struct{}

	mu       sync.Mutex
	password []byte
}

// take copies the password for one script, or nil once it is wiped.
func (g *grant) take() []byte {
	g.mu.Lock()
	defer g.mu.Unlock()
	return bytes.Clone(g.password)
}

func (g *grant) wipe() {
	g.mu.Lock()
	defer g.mu.Unlock()
	clear(g.password)
	g.password = nil
}

// failure is a wrong password, and the endpoint whose login it was for.
type failure struct {
	at time.Time
	ep string
}

// tries counts the wrong passwords for a server, over all its logins.
type tries struct {
	at []failure
	// blocked: a host that counts failures got one, for the login of blockedBy.
	blocked   time.Time
	blockedBy string
	// trying: one password is with the host. A second would be sent without
	// knowing whether the host counts failures.
	trying bool
}

// attempt is a password about to be tried for key, from the request on.
// Whatever ends sudo ends it, too.
type attempt struct {
	key       key
	cancelled bool
	reserved  bool // the host's one try is this one
}

// wait is how long no password may be tried, or 0.
func (t *tries) wait(now time.Time) time.Duration {
	t.at = slices.DeleteFunc(t.at, func(f failure) bool { return now.Sub(f.at) >= sudoWindow })
	if d := t.blocked.Sub(now); d > 0 {
		return d
	}
	if len(t.at) >= maxSudoTries {
		return sudoWindow - now.Sub(t.at[0].at)
	}
	return 0
}

func (k key) hostKey() string { return k.ws + "\x00" + k.host }

// begin makes an attempt that whatever ends sudo can cancel; settle ends it.
func (s *Service) begin(k key) *attempt {
	s.mu.Lock()
	defer s.mu.Unlock()
	a := &attempt{key: k}
	s.attempts[a] = struct{}{}
	return a
}

// reserve takes the one try of a's host, right before the password is sent.
func (s *Service) reserve(a *attempt) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if a.cancelled {
		return ErrSudoOff
	}
	now := s.cfg.Now()
	for h, t := range s.tries {
		if t.wait(now) == 0 && len(t.at) == 0 && !t.trying {
			delete(s.tries, h)
		}
	}
	t := s.triesOf(a.key)
	switch {
	case t.wait(now) > 0:
		return ErrSudoWait
	case t.trying:
		return ErrSudoTrying
	}
	t.trying, a.reserved = true, true
	return nil
}

// server is what the tries of k's host are counted under: the server's own SSH
// key once a connection showed it, so that one server entered as two hosts, or
// in two workspaces, has one count (R0.17, T197).
func (s *Service) server(k key) string {
	if fp := s.servers[k.hostKey()+"\x00"+k.ep]; fp != "" {
		return fp
	}
	return k.hostKey()
}

// learn notes which server k's host is, and brings its count along.
func (s *Service) learn(k key, fingerprint string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	was, now := s.server(k), "server\x00"+fingerprint
	old := s.tries[was]
	if fingerprint == "" || was == now || old != nil && old.trying {
		return
	}
	s.servers[k.hostKey()+"\x00"+k.ep] = now
	// Only what was counted before the server was known is brought along, once:
	// another key is another server.
	if old == nil || strings.HasPrefix(was, "server\x00") {
		return
	}
	delete(s.tries, was)
	t := s.triesOf(k)
	t.at = append(t.at, old.at...)
	slices.SortFunc(t.at, func(a, b failure) int { return a.at.Compare(b.at) })
	if old.blocked.After(t.blocked) {
		t.blocked, t.blockedBy = old.blocked, old.blockedBy
	}
}

func (s *Service) triesOf(k key) *tries {
	at := s.server(k)
	t := s.tries[at]
	if t == nil {
		t = &tries{}
		s.tries[at] = t
	}
	return t
}

// tried counts how a password fared. One that sudo accepted clears the count
// of its own login, as it does on the host. Whatever else may have reached sudo
// counts: a refusal, and every end that nobody knows.
func (s *Service) tried(k key, err error) {
	t := s.triesOf(k)
	notWrong := []error{sshx.ErrToolNotSent, sshx.ErrExecNotStarted, sshx.ErrSudoDenied, sshx.ErrSudoTerminal, sshx.ErrLoginChanged, sshx.ErrToolInput,
		sshx.ErrPinRevoked, sshx.ErrSealed, sshx.ErrNotFound, rbac.ErrForbidden, rbac.ErrNotMember, errStuck}
	switch {
	case err == nil:
		t.at = slices.DeleteFunc(t.at, func(f failure) bool { return f.ep == k.ep })
		if t.blockedBy == k.ep {
			t.blocked = time.Time{}
		}
	case errors.Is(err, sshx.ErrSudoCounts):
		// One wrong password is two failures there: a second could lock it.
		t.blocked, t.blockedBy = s.cfg.Now().Add(sudoWindow), k.ep
	case !slices.ContainsFunc(notWrong, func(n error) bool { return errors.Is(err, n) }):
		t.at = append(t.at, failure{s.cfg.Now(), k.ep})
	}
}

// settle gives the host's try back and counts how it fared.
func (s *Service) settle(a *attempt, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if a.reserved {
		a.reserved = false
		s.triesOf(a.key).trying = false
		s.tried(a.key, err)
	}
}

// forgetAttempt ends what begin began.
func (s *Service) forgetAttempt(a *attempt) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.attempts, a)
}

// SudoWait is how long no password is tried on the caller's host, or 0.
func (s *Service) SudoWait(who Caller) time.Duration {
	s.mu.Lock()
	defer s.mu.Unlock()
	if t := s.tries[s.server(who.key())]; t != nil {
		return t.wait(s.cfg.Now())
	}
	return 0
}

// sudoAllowed reads the host's rule.
func (s *Service) sudoAllowed(ctx context.Context, workspaceID, hostID string) (bool, error) {
	var one int
	err := s.cfg.DB.QueryRowContext(ctx, `SELECT 1 FROM sudo_hosts WHERE workspace_id = ? AND host_id = ?`, workspaceID, hostID).Scan(&one)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("reading the host's sudo rule: %w", err)
	}
	return true, nil
}

// maySudo checks everything but the connection: the tools' policy and right,
// use_sudo and the host's rule.
func (s *Service) maySudo(ctx context.Context, who Caller) error {
	if err := s.allowed(ctx, who, false); err != nil {
		return err
	}
	if err := rbac.CheckHost(ctx, s.cfg.Authz, who.UserID, rbac.PermUseSudo, who.WorkspaceID, who.HostID); err != nil {
		return err
	}
	ok, err := s.sudoAllowed(ctx, who.WorkspaceID, who.HostID)
	if err == nil && !ok {
		err = ErrSudoNotAllowed
	}
	return err
}

// TurnOnSudo tries password on the host once and keeps it for SudoFor if sudo
// takes it (T195). password stays the caller's, who wipes it. valid says
// whether the login session still is; it is asked while the password is kept.
func (s *Service) TurnOnSudo(ctx context.Context, who Caller, password []byte, valid func(context.Context) bool) (time.Time, error) {
	// Five minutes from the entry, by the wall clock: a computer that slept
	// does not add its sleep.
	until := s.cfg.Now().Add(SudoFor).Round(0)
	ev := s.event(&conn{key: who.key()}, ActionSudo)
	ev.Details["phase"] = "on"
	refuse := func(err error) (time.Time, error) { return time.Time{}, s.failure(ctx, ev, err) }
	if err := s.maySudo(ctx, who); err != nil {
		return refuse(err)
	}
	if !sshx.ValidSudoPassword(password) || valid == nil {
		return time.Time{}, ErrInput
	}
	try := s.begin(who.key())
	defer s.forgetAttempt(try)
	recorded := false // on and off are
	err := s.with(ctx, who, false, func(c *conn) error {
		if c.probe.root != RootNone {
			return ErrSudoNeedless
		}
		if !c.probe.sudo {
			return sshx.ErrSudoDenied
		}
		ev.Details["connection"] = c.client.ID
		// Connecting took its time: the rules are asked once more.
		if err := s.maySudo(ctx, who); err != nil {
			return err
		}
		s.learn(c.key, c.client.Fingerprint)
		if err := s.reserve(try); err != nil {
			return err
		}
		fate := errUnsettled // unless something is known, also after a panic
		defer func() { s.settle(try, fate) }()
		_, fate = s.runRoot(ctx, c, sshx.ToolSudoCheck, sshx.Root{Password: password}, nil, nil)
		if errors.Is(fate, sshx.ErrExecRefused) && !errors.Is(fate, sshx.ErrExecNotStarted) {
			// It may have reached sudo: with must not send it again.
			s.drop(c, endLost)
			return ErrSudoBroke
		}
		if fate != nil {
			return fate
		}
		// Recorded first: what cannot be recorded is not kept.
		ev.Details["seconds"] = int(SudoFor / time.Second)
		if err := s.append(ctx, ev); err != nil {
			return err
		}
		g := &grant{key: c.key, conn: c, until: until, stop: make(chan struct{}), use: make(chan struct{}, 1),
			password: bytes.Clone(password)}
		s.mu.Lock()
		// The user may have left or given up, and the session or the connection
		// ended, since the try.
		at, over := s.ended[c.key.session]
		if s.closing || c.gone || try.cancelled || ctx.Err() != nil || over && time.Since(at) < endedFor {
			s.mu.Unlock()
			g.wipe()
			s.sudoEnded(g, "left_meanwhile")
			recorded = true
			return ErrSudoOff
		}
		old := s.grants[c.key]
		s.grants[c.key] = g
		s.wg.Add(1)
		s.mu.Unlock()
		if old != nil {
			s.end(old, "replaced")
		}
		go s.watchSudo(context.WithoutCancel(ctx), g, valid)
		return nil
	})
	if err != nil {
		if recorded {
			return time.Time{}, err
		}
		return refuse(err)
	}
	return until, nil
}

// watchSudo ends a grant at its time, or as soon as something it stands on is
// gone: the login session, a right, the policy, the host's rule, the vault, the
// host's pins, its address or its login.
func (s *Service) watchSudo(ctx context.Context, g *grant, valid func(context.Context) bool) {
	defer s.wg.Done()
	over := time.NewTimer(g.until.Sub(s.cfg.Now()))
	defer over.Stop()
	tick := time.NewTicker(s.cfg.SudoWatch)
	defer tick.Stop()
	for {
		select {
		case <-g.stop:
			return
		case <-over.C:
			s.endSudo(g, "time")
			return
		case <-tick.C:
		}
		if why := s.sudoLost(ctx, g, valid); why != "" {
			s.endSudo(g, why)
			return
		}
	}
}

// sudoLost says why a grant must end now, or "".
func (s *Service) sudoLost(ctx context.Context, g *grant, valid func(context.Context) bool) string {
	// A request that was given up says nothing about the password.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), auditTimeout)
	defer cancel()
	k := g.key
	if !s.cfg.Now().Before(g.until) {
		return "time"
	}
	if valid != nil && !valid(ctx) {
		return "session_ended"
	}
	if err := s.maySudo(ctx, Caller{k.session, k.user, k.ws, k.host, k.ep}); err != nil {
		return reason(err)
	}
	if err := s.cfg.SSH.CheckTools(ctx, k.user, k.ws, g.conn.client); err != nil {
		return reason(err)
	}
	return ""
}

// endSudo forgets a grant, unless another took its place.
func (s *Service) endSudo(g *grant, why string) {
	s.mu.Lock()
	if s.grants[g.key] == g {
		delete(s.grants, g.key)
	}
	s.mu.Unlock()
	s.end(g, why)
}

// end wipes a grant that is no longer in the map, and records it, once.
func (s *Service) end(g *grant, why string) {
	s.mu.Lock()
	select {
	case <-g.stop:
		s.mu.Unlock()
		return
	default:
		close(g.stop)
	}
	c := s.conns[g.key]
	s.mu.Unlock()
	g.wipe()
	if c != nil {
		time.AfterFunc(s.cfg.SudoGrace, func() { s.dropStuck(c) })
	}
	s.sudoEnded(g, why)
}

// dropStuck ends a connection on which a script still holds a password for its
// input although no password is kept any more: the host does not end it. A
// change on the connection is not cut, and a password being tried on it is
// waited for.
func (s *Service) dropStuck(c *conn) {
	s.mu.Lock()
	stuck := c.secrets > 0 && s.grants[c.key] == nil
	for a := range s.attempts {
		if stuck && a.reserved && a.key == c.key {
			stuck = false
			time.AfterFunc(s.cfg.SudoGrace, func() { s.dropStuck(c) })
			break
		}
	}
	s.mu.Unlock()
	if stuck {
		s.drop(c, endStuck)
	}
}

func (s *Service) sudoEnded(g *grant, why string) {
	ev := s.event(g.conn, ActionSudo)
	ev.Details["phase"], ev.Details["reason"] = "off", why
	if err := s.append(context.Background(), ev); err != nil {
		s.cfg.Logger.Error("recording the end of sudo", "err", err)
	}
}

// endSudoWhere forgets every grant that match names.
func (s *Service) endSudoWhere(why string, match func(key) bool) {
	s.mu.Lock()
	var list []*grant
	for k, g := range s.grants {
		if match(k) {
			delete(s.grants, k)
			list = append(list, g)
		}
	}
	for a := range s.attempts {
		if match(a.key) {
			a.cancelled = true
		}
	}
	s.mu.Unlock()
	for _, g := range list {
		s.end(g, why)
	}
}

// TurnOffSudo forgets the caller's password. It asks for no right: forgetting
// is always allowed.
func (s *Service) TurnOffSudo(who Caller, left bool) {
	why := "user"
	if left {
		why = "left_page"
	}
	s.endSudoWhere(why, func(k key) bool { return k == who.key() })
}

// grantOf is the caller's live grant, or nil.
func (s *Service) grantOf(k key) *grant {
	s.mu.Lock()
	defer s.mu.Unlock()
	g := s.grants[k]
	if g == nil || !s.cfg.Now().Before(g.until) {
		return nil
	}
	return g
}

// canRoot reports whether c can do what needs root now.
func (s *Service) canRoot(c *conn) bool { return c.probe.root != RootNone || s.grantOf(c.key) != nil }

// how names a connection's way to root in an event.
func (s *Service) how(c *conn) string {
	switch {
	case c.probe.root == RootLogin:
		return "root_login"
	case c.probe.root == RootSudo:
		return "sudo_without_password"
	case s.grantOf(c.key) != nil:
		return "sudo_password"
	}
	return "none"
}

// root runs op with the login's way to root: none for a root login, "sudo -n"
// where it works, else the kept password. With must it fails without one;
// otherwise the script then runs as the login.
func (s *Service) root(ctx context.Context, c *conn, op sshx.ToolOp, must bool, args []string, body []byte) (sshx.ToolResult, error) {
	switch c.probe.root {
	case RootLogin:
		return s.runRoot(ctx, c, op, sshx.Root{}, args, body)
	case RootSudo:
		return s.runRoot(ctx, c, op, sshx.Root{Sudo: true}, args, body)
	}
	g := s.grantOf(c.key)
	if g == nil {
		if must {
			return sshx.ToolResult{}, ErrSudoOff
		}
		return s.runRoot(ctx, c, op, sshx.Root{}, args, body)
	}
	select {
	case g.use <- struct{}{}:
		defer func() { <-g.use }()
	case <-g.stop:
		return sshx.ToolResult{}, ErrSudoOff
	case <-ctx.Done():
		return sshx.ToolResult{}, ctx.Err()
	}
	// The same questions as the watch asks, right before it is used.
	if why := s.sudoLost(ctx, g, nil); why != "" {
		s.endSudo(g, why)
		return sshx.ToolResult{}, ErrSudoOff
	}
	pw := g.take()
	defer clear(pw)
	if len(pw) == 0 {
		return sshx.ToolResult{}, ErrSudoOff
	}
	res, err := s.runRoot(ctx, c, op, sshx.Root{Password: pw}, args, body)
	if errors.Is(err, sshx.ErrSudoPassword) || errors.Is(err, sshx.ErrSudoDenied) || errors.Is(err, sshx.ErrSudoTerminal) ||
		errors.Is(err, sshx.ErrLoginChanged) {
		if errors.Is(err, sshx.ErrSudoPassword) {
			s.mu.Lock()
			s.tried(c.key, err)
			s.mu.Unlock()
		}
		s.endSudo(g, reason(err))
	}
	return res, err
}

// SudoHost is a host where sudo is allowed.
type SudoHost struct {
	HostID, Name string
	AllowedAt    time.Time
}

// SudoHosts lists the hosts of the workspace where sudo is allowed
// (manage_workspace: the names are not for folder members).
func (s *Service) SudoHosts(ctx context.Context, actorID, workspaceID string) ([]SudoHost, error) {
	if err := s.cfg.Authz.Authorize(ctx, actorID, rbac.PermManageWorkspace, workspaceID); err != nil {
		return nil, err
	}
	rows, err := s.cfg.DB.QueryContext(ctx, `SELECT h.id, h.name, s.allowed_at FROM sudo_hosts s
		JOIN hosts h ON h.id = s.host_id AND h.workspace_id = s.workspace_id
		WHERE s.workspace_id = ? ORDER BY h.name COLLATE NOCASE LIMIT ?`, workspaceID, maxSudoHosts)
	if err != nil {
		return nil, fmt.Errorf("listing the hosts with sudo: %w", err)
	}
	defer func() { _ = rows.Close() }()
	list := []SudoHost{}
	for rows.Next() {
		var h SudoHost
		var at string
		if err := rows.Scan(&h.HostID, &h.Name, &at); err != nil {
			return nil, fmt.Errorf("listing the hosts with sudo: %w", err)
		}
		h.AllowedAt, _ = time.Parse(time.RFC3339Nano, at)
		list = append(list, h)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("listing the hosts with sudo: %w", err)
	}
	return list, nil
}

// AllowSudo sets a host's rule (manage_workspace); tools.sudo_rule commits with
// it. Taking it back ends sudo there at once.
func (s *Service) AllowSudo(ctx context.Context, actorID, workspaceID, hostID string, allow bool) error {
	ev := audit.Event{UserID: auditID(actorID), WorkspaceID: auditID(workspaceID), Target: "host:" + auditID(hostID),
		Action: ActionSudoRule, Result: "success", Details: map[string]any{"allowed": allow}}
	fail := func(err error) error { return s.failure(ctx, ev, err) }
	if err := s.cfg.Authz.Authorize(ctx, actorID, rbac.PermManageWorkspace, workspaceID); err != nil {
		return fail(err)
	}
	tx, err := s.cfg.DB.BeginTx(ctx, nil)
	if err != nil {
		return fail(fmt.Errorf("starting transaction: %w", err))
	}
	defer func() { _ = tx.Rollback() }()
	var name string
	err = tx.QueryRowContext(ctx, `SELECT name FROM hosts WHERE workspace_id = ? AND id = ?`, workspaceID, hostID).Scan(&name)
	if errors.Is(err, sql.ErrNoRows) {
		_ = tx.Rollback()
		return fail(sshx.ErrNotFound)
	}
	if err == nil && allow {
		_, err = tx.ExecContext(ctx, `INSERT INTO sudo_hosts (host_id, workspace_id, allowed_at, allowed_by) VALUES (?, ?, ?, ?)
			ON CONFLICT (host_id) DO NOTHING`, hostID, workspaceID, s.cfg.Now().UTC().Format(time.RFC3339Nano), actorID)
	} else if err == nil {
		_, err = tx.ExecContext(ctx, `DELETE FROM sudo_hosts WHERE workspace_id = ? AND host_id = ?`, workspaceID, hostID)
	}
	if err == nil {
		ev.Details["name"] = auditText(name)
		err = s.cfg.Audit.AppendTx(ctx, tx, ev)
	}
	if err == nil {
		err = tx.Commit()
	}
	if err != nil {
		_ = tx.Rollback()
		return fail(fmt.Errorf("writing the host's sudo rule: %w", err))
	}
	if !allow {
		s.endSudoWhere("sudo_not_allowed", func(k key) bool { return k.ws == workspaceID && k.host == hostID })
	}
	return nil
}

func (w Caller) key() key {
	return key{w.Session, w.UserID, w.WorkspaceID, w.HostID, w.EndpointID}
}

// sameName compares what the user typed with the host's name.
func sameName(typed, name string) bool { return name != "" && strings.TrimSpace(typed) == name }
