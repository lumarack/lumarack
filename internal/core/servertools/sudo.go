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
	// ErrSudoNeedless: the login has root without a password.
	ErrSudoNeedless = errors.New("the login needs no sudo password")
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

// tries counts the wrong passwords for a host, those being tried included.
type tries struct {
	at      []time.Time
	blocked time.Time
}

// reserve counts a try before it is made, or answers how long to wait.
func (s *Service) reserve(k key) (time.Duration, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.cfg.Now()
	for h, t := range s.tries {
		t.at = slices.DeleteFunc(t.at, func(a time.Time) bool { return now.Sub(a) >= sudoWindow })
		if len(t.at) == 0 && !now.Before(t.blocked) {
			delete(s.tries, h)
		}
	}
	h := k.ws + "\x00" + k.host
	t := s.tries[h]
	if t == nil {
		t = &tries{}
		s.tries[h] = t
	}
	if now.Before(t.blocked) {
		return t.blocked.Sub(now), false
	}
	if len(t.at) >= maxSudoTries {
		return sudoWindow - now.Sub(t.at[0]), false
	}
	t.at = append(t.at, now)
	return 0, true
}

// tried settles a reserved try by its result. Only a password that sudo
// refused stays counted; one it accepted clears the host's count, as it does
// on the host.
func (s *Service) tried(k key, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	t := s.tries[k.ws+"\x00"+k.host]
	if t == nil {
		return
	}
	switch {
	case err == nil:
		t.at, t.blocked = nil, time.Time{}
	case errors.Is(err, sshx.ErrSudoCounts):
		// One wrong password is two failures there: a second could lock it.
		t.blocked = s.cfg.Now().Add(sudoWindow)
	case errors.Is(err, sshx.ErrSudoPassword), errors.Is(err, sshx.ErrExecTimeout), errors.Is(err, sshx.ErrExecRefused),
		errors.Is(err, sshx.ErrToolOutput):
		// Nobody knows how the last three ended: they count.
	default:
		if n := len(t.at); n > 0 {
			t.at = t.at[:n-1]
		}
	}
}

// SudoWait is how long no password is tried on the caller's host, or 0.
func (s *Service) SudoWait(who Caller) time.Duration {
	s.mu.Lock()
	defer s.mu.Unlock()
	t := s.tries[who.WorkspaceID+"\x00"+who.HostID]
	if t == nil {
		return 0
	}
	now := s.cfg.Now()
	if d := t.blocked.Sub(now); d > 0 {
		return d
	}
	at := slices.DeleteFunc(slices.Clone(t.at), func(a time.Time) bool { return now.Sub(a) >= sudoWindow })
	if len(at) >= maxSudoTries {
		return sudoWindow - now.Sub(at[0])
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
	var until time.Time
	ev := s.event(&conn{key: who.key()}, ActionSudo)
	ev.Details["phase"] = "on"
	refuse := func(err error) (time.Time, error) { return time.Time{}, s.failure(ctx, ev, err) }
	if err := s.maySudo(ctx, who); err != nil {
		return refuse(err)
	}
	if !sshx.ValidSudoPassword(password) || valid == nil {
		return time.Time{}, ErrInput
	}
	err := s.with(ctx, who, false, func(c *conn) error {
		if c.probe.root != RootNone {
			return ErrSudoNeedless
		}
		if !c.probe.sudo {
			return sshx.ErrSudoDenied
		}
		ev.Details["connection"] = c.client.ID
		if _, ok := s.reserve(c.key); !ok {
			return ErrSudoWait
		}
		_, err := s.runRoot(ctx, c, sshx.ToolSudoCheck, sshx.Root{Password: password}, nil, nil)
		s.tried(c.key, err)
		if err != nil {
			return err
		}
		// Recorded first: what cannot be recorded is not kept.
		ev.Details["seconds"] = int(SudoFor / time.Second)
		if err := s.append(ctx, ev); err != nil {
			return err
		}
		g := &grant{key: c.key, conn: c, until: s.cfg.Now().Add(SudoFor), stop: make(chan struct{}), use: make(chan struct{}, 1),
			password: bytes.Clone(password)}
		s.mu.Lock()
		// The session may have ended, or the connection, since the try.
		at, over := s.ended[c.key.session]
		if s.closing || c.gone || over && time.Since(at) < endedFor {
			s.mu.Unlock()
			g.wipe()
			s.sudoEnded(g, "session_ended")
			return rbac.ErrForbidden
		}
		old := s.grants[c.key]
		s.grants[c.key] = g
		s.wg.Add(1)
		s.mu.Unlock()
		if old != nil {
			s.end(old, "replaced")
		}
		until = g.until
		go s.watchSudo(context.WithoutCancel(ctx), g, valid)
		return nil
	})
	if err != nil {
		return refuse(err)
	}
	return until, nil
}

// watchSudo ends a grant at its time, or as soon as something it stands on is
// gone: the login session, a right, the policy, the host's rule, the vault, the
// host's pins, its address or its login.
func (s *Service) watchSudo(ctx context.Context, g *grant, valid func(context.Context) bool) {
	defer s.wg.Done()
	over := time.NewTimer(SudoFor)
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
	ctx, cancel := context.WithTimeout(ctx, auditTimeout)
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
	s.mu.Unlock()
	g.wipe()
	s.sudoEnded(g, why)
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
			if _, ok := s.reserve(c.key); ok {
				s.tried(c.key, err)
			}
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
