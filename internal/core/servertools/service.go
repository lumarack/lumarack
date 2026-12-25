package servertools

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/lumarack/lumarack/internal/core/audit"
	"github.com/lumarack/lumarack/internal/core/inventory"
	"github.com/lumarack/lumarack/internal/core/org"
	"github.com/lumarack/lumarack/internal/core/rbac"
	"github.com/lumarack/lumarack/internal/core/sshx"
	"github.com/lumarack/lumarack/internal/termtext"
)

// Audit actions.
const (
	ActionPolicy  = "tools.policy"
	ActionSession = "tools.session"
	ActionView    = "tools.view"
	ActionLogs    = "tools.logs"
	ActionChange  = "tools.change"
)

// Bounds.
const (
	// MaxPerUser and MaxConnections bound the held connections.
	MaxPerUser     = 4
	MaxConnections = 64
	// maxParallel bounds the scripts at once on one connection.
	maxParallel = 3
	// slotWait is how long a script waits for its turn on a connection.
	slotWait = 10 * time.Second
	// idleTimeout closes a connection nobody used.
	idleTimeout = 2 * time.Minute
	// openTimeout bounds connecting, below the API's limit for a request.
	openTimeout  = 20 * time.Second
	auditTimeout = 5 * time.Second
	// maxSeen bounds what a connection remembers to have recorded.
	maxSeen = 256
	// envProd is the environment whose changes need the host's name typed.
	envProd = "prod"
	// Ends of a connection that wait for a change under way on it.
	endIdle  = "idle"
	endLost  = "connection_lost"
	endStuck = "stuck"
	// endedFor is how long a signed-out session is remembered: longer than a
	// request takes.
	endedFor = time.Minute
)

// Errors.
var (
	ErrDisabled      = errors.New("the server tools are off for this workspace")
	ErrViewOnly      = errors.New("the server tools only show in this workspace")
	ErrInvalidPolicy = errors.New("the policy must be off, view or change")
	ErrLimit         = errors.New("too many open server tool connections")
	ErrInput         = errors.New("the request is not valid")
	// ErrNeedsRoot: the login is not root, "sudo -n" does not work and no sudo
	// password is kept.
	ErrNeedsRoot = errors.New("this needs root")
	// ErrUnavailable: the host has no such tool, or it cannot be used.
	ErrUnavailable = errors.New("the tool is not available on the host")
	ErrGone        = errors.New("it does not exist on the host any more")
	ErrChanged     = errors.New("it was changed on the host meanwhile")
	// ErrFailed: the host ran the command, which failed.
	ErrFailed = errors.New("the host refused or failed the change")
	// ErrUnknownOutcome: nobody can say whether the change happened.
	ErrUnknownOutcome = errors.New("the change was sent, but its result is not known")
	// ErrUnrecorded: the change happened, but its result event is missing.
	ErrUnrecorded      = errors.New("the change was made, but could not be recorded")
	ErrProdUnconfirmed = errors.New("a change on a prod host needs a confirmation")
	// ErrCritical: the change could cut the connection to the host.
	ErrCritical = errors.New("the change could cut the connection to the host")
	// ErrNoWayBack: the old crontab could not be kept, so nothing changed.
	ErrNoWayBack   = errors.New("the previous crontab could not be kept")
	ErrNotEditable = errors.New("the crontab cannot be edited here")
	// ErrBusy: the host's package manager is at work.
	ErrBusy = errors.New("the host's package manager is at work")
	// ErrPlanChanged: the installation would not be what was shown.
	ErrPlanChanged = errors.New("the update would change something else than shown")
	// ErrRemovals: it would remove packages, which nobody confirmed.
	ErrRemovals = errors.New("the update would remove packages")
	// ErrBinary: the file is no text.
	ErrBinary = errors.New("the file is not text")
	// ErrUnreadable: the login may not read the file.
	ErrUnreadable = errors.New("the login may not read the file")
	// ErrClosing: Lumarack is shutting down.
	ErrClosing = errors.New("the server tools are closing")
	// errStuck: the host does not end the scripts it was sent.
	errStuck = errors.New("no script slot became free")
)

// Mode is a workspace's policy.
type Mode string

// Policy modes. View holds for admins, too.
const (
	ModeOff    Mode = "off"
	ModeView   Mode = "view"
	ModeChange Mode = "change"
)

// Valid reports whether m is a mode.
func (m Mode) Valid() bool { return m == ModeOff || m == ModeView || m == ModeChange }

// Authorizer is rbac's workspace-wide check; rbac.CheckHost asks per host.
type Authorizer interface {
	Authorize(ctx context.Context, userID string, perm rbac.Permission, workspaceID string) error
}

// SSH is what the tools need from sshx.
type SSH interface {
	Connect(ctx context.Context, actorID, workspaceID, hostID, endpointID string) (*sshx.Client, error)
	RunTool(ctx context.Context, actorID, workspaceID string, c *sshx.Client, op sshx.ToolOp, root sshx.Root, args []string,
		body []byte, done chan<- struct{}) (sshx.ToolResult, error)
	CheckTools(ctx context.Context, actorID, workspaceID string, c *sshx.Client) error
}

// Inventory resolves a host's name and environment.
type Inventory interface {
	Host(ctx context.Context, workspaceID, hostID string) (inventory.HostView, []inventory.Endpoint, error)
	HostSettings(ctx context.Context, workspaceID, hostID string) (org.Settings, org.ResolvedSettings, error)
}

// Config is what a Service needs.
type Config struct {
	DB        *sql.DB
	Audit     *audit.Log
	Authz     Authorizer
	SSH       SSH
	Inventory Inventory
	// Logger gets what cannot be recorded; nil discards it.
	Logger *slog.Logger
	Now    func() time.Time
	// Idle, SudoWatch and SudoGrace override idleTimeout, sudoWatch and
	// sudoGrace (tests).
	Idle, SudoWatch, SudoGrace time.Duration
}

// Service holds the connections and runs the tools.
type Service struct {
	cfg Config

	mu    sync.Mutex
	conns map[key]*conn
	// closing: Close began; changes counts those running, which it waits for.
	closing bool
	// ended are the login sessions that signed out a moment ago: a request of
	// theirs that was under way opens nothing any more.
	ended map[string]time.Time
	// grants are the kept sudo passwords, tries the wrong ones by host.
	// attempts are the passwords being tried now, by whom.
	grants map[key]*grant
	tries  map[string]*tries
	// servers names the server behind a host, by its SSH key.
	servers  map[string]string
	attempts map[*attempt]struct{}
	wg       sync.WaitGroup // connections being opened or ended
	changes  sync.WaitGroup
}

// New returns a service.
func New(cfg Config) *Service {
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.New(slog.DiscardHandler)
	}
	if cfg.Idle <= 0 {
		cfg.Idle = idleTimeout
	}
	if cfg.SudoWatch <= 0 {
		cfg.SudoWatch = sudoWatch
	}
	if cfg.SudoGrace <= 0 {
		cfg.SudoGrace = sudoGrace
	}
	return &Service{cfg: cfg, conns: map[key]*conn{}, ended: map[string]time.Time{}, grants: map[key]*grant{},
		tries: map[string]*tries{}, servers: map[string]string{}, attempts: map[*attempt]struct{}{}}
}

// Caller is who asks about which host: the user, in one login session.
type Caller struct {
	Session, UserID, WorkspaceID, HostID, EndpointID string
}

type key struct{ session, user, ws, host, ep string }

// conn is one held connection. ready is closed once client or err is set.
type conn struct {
	key    key
	ready  chan struct{}
	err    error
	client *sshx.Client
	probe  probe
	slots  chan struct{}

	// guarded by Service.mu
	uses   int
	timer  *time.Timer
	opened bool // open handed the connection over; drop ends it from then on
	gone   bool
	// changing counts the changes under way. Trouble with something else on
	// the connection only retires it then: it ends with the last of them.
	changing int
	// secrets counts the scripts that were given a password and are not over.
	secrets int
	retired string
	seen    map[string]bool
	// names are the containers' names by ID, as the host last gave them.
	names map[string]string
}

// Policy returns the workspace's policy; no row means off.
func (s *Service) Policy(ctx context.Context, workspaceID string) (Mode, error) {
	return policy(ctx, s.cfg.DB, workspaceID)
}

type querier interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

func policy(ctx context.Context, q querier, workspaceID string) (Mode, error) {
	m := ModeOff
	err := q.QueryRowContext(ctx, `SELECT mode FROM server_tools_policies WHERE workspace_id = ?`, workspaceID).Scan(&m)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return ModeOff, fmt.Errorf("reading the server tools policy: %w", err)
	}
	if !m.Valid() {
		return ModeOff, nil
	}
	return m, nil
}

// SetPolicy sets the workspace's policy (manage_workspace); tools.policy
// commits with it.
func (s *Service) SetPolicy(ctx context.Context, actorID, workspaceID string, m Mode) error {
	ev := audit.Event{UserID: auditID(actorID), WorkspaceID: auditID(workspaceID), Target: "workspace:" + auditID(workspaceID),
		Action: ActionPolicy, Result: "success", Details: map[string]any{}}
	fail := func(err error) error { return s.failure(ctx, ev, err) }
	if err := s.cfg.Authz.Authorize(ctx, actorID, rbac.PermManageWorkspace, workspaceID); err != nil {
		return fail(err)
	}
	if !m.Valid() {
		return fail(ErrInvalidPolicy)
	}
	tx, err := s.cfg.DB.BeginTx(ctx, nil)
	if err != nil {
		return fail(fmt.Errorf("starting transaction: %w", err))
	}
	defer func() { _ = tx.Rollback() }()
	old, err := policy(ctx, tx, workspaceID)
	if err == nil {
		_, err = tx.ExecContext(ctx, `INSERT INTO server_tools_policies (workspace_id, mode, updated_at, updated_by)
			VALUES (?, ?, ?, ?) ON CONFLICT (workspace_id) DO UPDATE SET mode = excluded.mode,
			updated_at = excluded.updated_at, updated_by = excluded.updated_by`,
			workspaceID, string(m), s.cfg.Now().UTC().Format(time.RFC3339Nano), actorID)
	}
	if err == nil {
		ev.Details["mode"], ev.Details["old_mode"] = string(m), string(old)
		err = s.cfg.Audit.AppendTx(ctx, tx, ev)
	}
	if err == nil {
		err = tx.Commit()
	}
	if err != nil {
		_ = tx.Rollback()
		return fail(fmt.Errorf("writing the server tools policy: %w", err))
	}
	if m != old {
		s.endSudoWhere("policy", func(k key) bool { return k.ws == workspaceID })
	}
	return nil
}

// allowed checks the policy and the caller's right on the host. A hidden host
// answers sshx.ErrNotFound, as a missing one.
func (s *Service) allowed(ctx context.Context, who Caller, change bool) error {
	perm := rbac.PermViewServerTools
	if change {
		perm = rbac.PermChangeServerTools
	}
	if err := rbac.CheckHost(ctx, s.cfg.Authz, who.UserID, perm, who.WorkspaceID, who.HostID); err != nil {
		if errors.Is(err, rbac.ErrNotVisible) {
			return sshx.ErrNotFound
		}
		return err
	}
	m, err := s.Policy(ctx, who.WorkspaceID)
	switch {
	case err != nil:
		return err
	case m == ModeOff:
		return ErrDisabled
	case change && m != ModeChange:
		return ErrViewOnly
	}
	return nil
}

// with runs fn on the caller's connection to the host, opening it if there is
// none. A connection found dead is replaced once, but never for a change.
func (s *Service) with(ctx context.Context, who Caller, change bool, fn func(*conn) error) error {
	for attempt := 0; ; attempt++ {
		if err := s.allowed(ctx, who, change); err != nil {
			gone := errors.Is(err, ErrDisabled) || errors.Is(err, rbac.ErrNotMember) || errors.Is(err, sshx.ErrNotFound)
			if gone || !change && errors.Is(err, rbac.ErrForbidden) {
				// They may not look either, so nothing stays open for them.
				s.forget(who)
			}
			return err
		}
		c, err := s.acquire(ctx, who)
		if err != nil {
			return err
		}
		err = func() error {
			defer s.release(c)
			return fn(c)
		}()
		if errors.Is(err, errStuck) {
			s.drop(c, endStuck)
			return sshx.ErrExecTimeout
		}
		if change && errors.Is(err, ErrUnknownOutcome) {
			s.drop(c, endLost)
			return err
		}
		if errors.Is(err, sshx.ErrPinRevoked) || errors.Is(err, sshx.ErrSealed) || errors.Is(err, rbac.ErrForbidden) {
			s.drop(c, "access_revoked")
			return err
		}
		if !errors.Is(err, sshx.ErrExecRefused) {
			return err
		}
		s.drop(c, endLost)
		if change || attempt > 0 {
			return err
		}
	}
}

func (s *Service) acquire(ctx context.Context, who Caller) (*conn, error) {
	k := who.key()
	s.mu.Lock()
	if s.closing {
		s.mu.Unlock()
		return nil, ErrClosing
	}
	if at, ok := s.ended[who.Session]; ok && time.Since(at) < endedFor {
		s.mu.Unlock()
		return nil, rbac.ErrForbidden
	}
	c := s.conns[k]
	if c == nil {
		n := 0
		for o := range s.conns {
			if o.user == k.user {
				n++
			}
		}
		if n >= MaxPerUser || len(s.conns) >= MaxConnections {
			s.mu.Unlock()
			return nil, ErrLimit
		}
		c = &conn{key: k, ready: make(chan struct{}), slots: make(chan struct{}, maxParallel), seen: map[string]bool{}}
		s.conns[k] = c
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			s.open(context.WithoutCancel(ctx), c)
		}()
	}
	c.uses++
	if c.timer != nil {
		c.timer.Stop()
		c.timer = nil
	}
	s.mu.Unlock()
	select {
	case <-c.ready:
	case <-ctx.Done():
		s.release(c)
		return nil, ctx.Err()
	}
	if c.err != nil {
		s.release(c)
		return nil, c.err
	}
	return c, nil
}

func (s *Service) release(c *conn) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if c.uses--; c.uses == 0 && !c.gone {
		c.timer = time.AfterFunc(s.cfg.Idle, func() { s.drop(c, endIdle) })
	}
}

// open connects, asks the host what it has and records the session.
func (s *Service) open(ctx context.Context, c *conn) {
	defer close(c.ready)
	ctx, cancel := context.WithTimeout(ctx, openTimeout)
	defer cancel()
	k := c.key
	client, err := s.cfg.SSH.Connect(ctx, k.user, k.ws, k.host, k.ep)
	if err == nil {
		c.client = client
		ev := s.event(c, ActionSession)
		ev.Details["phase"] = "start"
		if err = s.append(ctx, ev); err == nil {
			err = s.runProbe(ctx, c)
			if err != nil {
				s.endEvent(c, "probe_failed")
			}
		}
	}
	if err == nil {
		s.mu.Lock()
		// In one step: drop either sees opened and ends the connection, or it
		// set gone and leaves that to this function.
		c.opened = !c.gone
		opened := c.opened
		s.mu.Unlock()
		if opened {
			return
		}
		s.endEvent(c, "closed")
		err = sshx.ErrFilesClosed
	}
	c.err = err
	s.mu.Lock()
	c.gone = true
	if s.conns[k] == c {
		delete(s.conns, k)
	}
	s.mu.Unlock()
	if client != nil {
		_ = client.Close()
	}
}

// drop closes a connection and records its end, once.
func (s *Service) drop(c *conn, reason string) {
	s.mu.Lock()
	if c.gone || reason == endIdle && c.uses > 0 {
		s.mu.Unlock()
		return
	}
	if c.changing > 0 && (reason == endLost || reason == endStuck) {
		c.retired = reason
		if s.conns[c.key] == c {
			delete(s.conns, c.key)
		}
		s.mu.Unlock()
		return
	}
	s.wg.Add(1)
	defer s.wg.Done()
	c.gone = true
	if c.timer != nil {
		c.timer.Stop()
	}
	if s.conns[c.key] == c {
		delete(s.conns, c.key)
	}
	opened := c.opened
	s.mu.Unlock()
	if !opened {
		return // open sees gone and ends it
	}
	_ = c.client.Close()
	s.endEvent(c, reason)
}

func (s *Service) endEvent(c *conn, reason string) {
	ev := s.event(c, ActionSession)
	ev.Details["phase"], ev.Details["reason"] = "end", reason
	if err := s.append(context.Background(), ev); err != nil {
		s.cfg.Logger.Error("recording the end of a server tools connection", "err", err)
	}
}

// forget drops the caller's connection, once they may not use it any more.
func (s *Service) forget(who Caller) {
	s.mu.Lock()
	c := s.conns[who.key()]
	s.mu.Unlock()
	if c != nil {
		s.drop(c, "access_revoked")
	}
	s.endSudoWhere("access_revoked", func(k key) bool { return k == who.key() })
}

// EndSession is CloseSession for a session that is over: nothing opens for it
// any more.
func (s *Service) EndSession(session string) {
	s.mu.Lock()
	for k, at := range s.ended {
		if time.Since(at) >= endedFor {
			delete(s.ended, k)
		}
	}
	s.ended[session] = time.Now()
	s.mu.Unlock()
	s.CloseSession(session)
}

// CloseSession ends the connections of a login session that goes on (Lock).
func (s *Service) CloseSession(session string) {
	match := func(k key) bool { return k.session == session }
	s.closeWhere("signed_out", match)
	s.endSudoWhere("signed_out", match)
}

// Close lets running changes end and record their result, for at most the
// time one may take, then ends every connection. Nothing starts any more.
func (s *Service) Close() {
	s.mu.Lock()
	s.closing = true
	s.mu.Unlock()
	s.endSudoWhere("shutdown", func(key) bool { return true })
	ended := make(chan struct{})
	go func() {
		defer close(ended)
		s.changes.Wait()
	}()
	select {
	case <-ended:
	case <-time.After(slotWait + sshx.ToolTimeout + 2*auditTimeout):
		s.cfg.Logger.Error("a change on a host did not end before the shutdown")
	}
	s.closeWhere("shutdown", func(key) bool { return true })
	select { // a change that was cut off still records that
	case <-ended:
	case <-time.After(auditTimeout):
	}
	s.wg.Wait()
}

func (s *Service) closeWhere(reason string, match func(key) bool) {
	s.mu.Lock()
	var list []*conn
	for k, c := range s.conns {
		if match(k) {
			list = append(list, c)
		}
	}
	s.mu.Unlock()
	for _, c := range list {
		s.drop(c, reason)
	}
}

// run runs a script that needs no root.
func (s *Service) run(ctx context.Context, c *conn, op sshx.ToolOp, args []string, body []byte) (sshx.ToolResult, error) {
	return s.runRoot(ctx, c, op, sshx.Root{}, args, body)
}

// runRoot runs a script on c. Its place on the connection is free again only once
// the host ended the script, also when its time ran out before: so what an
// unwilling host makes us keep stays bounded.
func (s *Service) runRoot(ctx context.Context, c *conn, op sshx.ToolOp, root sshx.Root, args []string, body []byte) (sshx.ToolResult, error) {
	wait := time.NewTimer(slotWait)
	defer wait.Stop()
	select {
	case c.slots <- struct{}{}:
	case <-ctx.Done():
		return sshx.ToolResult{}, fmt.Errorf("%w: %w", sshx.ErrToolNotSent, ctx.Err())
	case <-wait.C:
		return sshx.ToolResult{}, errStuck
	}
	secret := 0
	if len(root.Password) > 0 {
		secret = 1
	}
	s.mu.Lock()
	c.secrets += secret
	s.mu.Unlock()
	done := make(chan struct{})
	go func() {
		<-done
		s.mu.Lock()
		c.secrets -= secret
		s.mu.Unlock()
		<-c.slots
	}()
	return s.cfg.SSH.RunTool(ctx, c.key.user, c.key.ws, c.client, op, root, args, body, done)
}

// --- events ---

func (s *Service) event(c *conn, action string) audit.Event {
	ev := audit.Event{UserID: auditID(c.key.user), WorkspaceID: auditID(c.key.ws), Target: "endpoint:" + auditID(c.key.ep),
		Action: action, Result: "success", Details: map[string]any{"host": auditID(c.key.host)}}
	if c.client != nil {
		ev.Details["connection"] = c.client.ID
	}
	return ev
}

func (s *Service) append(ctx context.Context, ev audit.Event) error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), auditTimeout)
	defer cancel()
	if err := s.cfg.Audit.Append(ctx, ev); err != nil {
		return fmt.Errorf("writing audit event: %w", err)
	}
	return nil
}

// once records ev the first time name comes up on c. What cannot be recorded
// is not shown.
func (s *Service) once(ctx context.Context, c *conn, name string, ev audit.Event) error {
	s.mu.Lock()
	done := c.seen[name]
	s.mu.Unlock()
	if done {
		return nil
	}
	if err := s.append(ctx, ev); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(c.seen) < maxSeen {
		c.seen[name] = true
	}
	return nil
}

func (s *Service) viewed(ctx context.Context, c *conn, tool string) error {
	ev := s.event(c, ActionView)
	ev.Details["tool"] = tool
	if c.probe.root == RootNone && s.grantOf(c.key) != nil {
		ev.Details["root"] = s.how(c)
		tool += " sudo"
	}
	return s.once(ctx, c, "view "+tool, ev)
}

func (s *Service) readLog(ctx context.Context, c *conn, source, object string) error {
	ev := s.event(c, ActionLogs)
	ev.Details["source"] = source
	if object != "" {
		ev.Details["object"] = auditText(object)
	}
	if c.probe.root == RootNone && s.grantOf(c.key) != nil {
		ev.Details["root"] = s.how(c)
		source += " sudo"
	}
	return s.once(ctx, c, "logs "+source+" "+object, ev)
}

// failure records a refused change.
func (s *Service) failure(ctx context.Context, ev audit.Event, cause error) error {
	ev.Result, ev.Details["error"] = "failure", reason(cause)
	if err := s.append(ctx, ev); err != nil {
		return errors.Join(cause, sshx.ErrNotAudited, err)
	}
	return cause
}

// reason is a constant word for an error; device text never gets here.
func reason(err error) string {
	for _, r := range []struct {
		err  error
		word string
	}{
		{rbac.ErrForbidden, "permission_denied"}, {rbac.ErrNotMember, "not_member"}, {sshx.ErrNotFound, "not_found"}, {ErrInvalidPolicy, "invalid_policy"},
		{ErrViewOnly, "view_only"}, {ErrDisabled, "tools_off"}, {ErrNeedsRoot, "needs_root"}, {ErrGone, "gone"}, {ErrChanged, "changed"}, {ErrFailed, "failed"}, {ErrNoWayBack, "no_way_back"},
		{ErrNotEditable, "not_editable"}, {ErrUnknownOutcome, "unknown"}, {sshx.ErrExecRefused, "refused"},
		{sshx.ErrPinRevoked, "pin_revoked"}, {sshx.ErrSealed, "sealed"}, {ErrSudoOff, "sudo_off"},
		{ErrSudoNotAllowed, "sudo_not_allowed"}, {ErrSudoWait, "too_many_tries"}, {ErrSudoNeedless, "not_needed"},
		{sshx.ErrSudoPassword, "wrong_password"}, {sshx.ErrSudoDenied, "not_in_sudoers"}, {sshx.ErrSudoTerminal, "needs_terminal"},
		{sshx.ErrLoginChanged, "login_changed"}, {ErrSudoBroke, "connection_lost"}, {ErrSudoTrying, "being_tried"}, {ErrBusy, "busy"}, {ErrPlanChanged, "plan_changed"}, {ErrRemovals, "removals"},
	} {
		if errors.Is(err, r.err) {
			return r.word
		}
	}
	return "internal"
}

// Confirm is what the user confirmed before a change.
type Confirm struct {
	// Host is the host's name, typed, on a prod host.
	Host string
	// Critical: the user was told that the change can cut the connection.
	Critical bool
}

// recorded is the error of a change whose two events are written.
type recorded struct{ error }

func (r recorded) Unwrap() error { return r.error }

// changing is with for a change. One that the policy or the login's rights
// refuse is recorded; the questions for a confirmation are not refusals.
func (s *Service) changing(ctx context.Context, who Caller, details map[string]any, fn func(*conn) error) error {
	err := s.with(ctx, who, true, fn)
	var done recorded
	if errors.As(err, &done) {
		return done.error
	}
	refused := []error{ErrViewOnly, ErrDisabled, ErrNeedsRoot, ErrSudoOff, rbac.ErrForbidden, rbac.ErrNotMember, sshx.ErrNotFound, sshx.ErrPinRevoked,
		sshx.ErrSealed}
	if slices.ContainsFunc(refused, func(r error) bool { return errors.Is(err, r) }) {
		ev := s.event(&conn{key: who.key()}, ActionChange)
		for k, v := range details {
			ev.Details[k] = v
		}
		return s.failure(ctx, ev, err)
	}
	return err
}

// change runs do, a change of the host, between its two events. Without the
// first nothing runs. do keeps running when the request ends.
func (s *Service) change(ctx context.Context, c *conn, confirm Confirm, details map[string]any, do func(context.Context) error) error {
	_, r, err := s.cfg.Inventory.HostSettings(ctx, c.key.ws, c.key.host)
	if err != nil {
		return fmt.Errorf("reading the host's environment: %w", err)
	}
	prod := r.Environment.Value != nil && *r.Environment.Value == envProd
	if prod {
		h, _, err := s.cfg.Inventory.Host(ctx, c.key.ws, c.key.host)
		if err != nil {
			return fmt.Errorf("reading the host's name: %w", err)
		}
		if !sameName(confirm.Host, h.Name) {
			return ErrProdUnconfirmed
		}
	}
	event := func(phase string) audit.Event {
		ev := s.event(c, ActionChange)
		for k, v := range details {
			ev.Details[k] = v
		}
		ev.Details["phase"], ev.Details["prod"] = phase, prod
		return ev
	}
	// Opening the connection and looking at the object took time.
	if err := s.allowed(ctx, Caller{c.key.session, c.key.user, c.key.ws, c.key.host, c.key.ep}, true); err != nil {
		return err
	}
	// From here on Close waits, and trouble elsewhere on the connection does
	// not cut it.
	s.mu.Lock()
	if s.closing || c.gone {
		closing := s.closing
		s.mu.Unlock()
		if closing {
			return ErrClosing
		}
		return sshx.ErrExecRefused
	}
	s.changes.Add(1)
	c.changing++
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		c.changing--
		retired := c.retired
		last := c.changing == 0
		s.mu.Unlock()
		if last && retired != "" {
			s.drop(c, retired)
		}
		s.changes.Done()
	}()
	if err := s.append(ctx, event("start")); err != nil {
		return err
	}
	cause := do(context.WithoutCancel(ctx))
	if errors.Is(cause, sshx.ErrExecTimeout) || errors.Is(cause, sshx.ErrToolOutput) || errors.Is(cause, sshx.ErrExecTooLarge) ||
		errors.Is(cause, sshx.ErrExecRefused) {
		cause = ErrUnknownOutcome
	}
	ev := event("end")
	if cause != nil {
		ev.Result, ev.Details["error"] = "failure", reason(cause)
	}
	if err := s.append(ctx, ev); err != nil {
		if cause == nil {
			return recorded{errors.Join(ErrUnrecorded, err)}
		}
		return recorded{errors.Join(cause, sshx.ErrNotAudited)}
	}
	if cause != nil {
		return recorded{cause}
	}
	return nil
}

func auditID(v string) string {
	if v == "" || len(v) > 64 || auditText(v) != v {
		return "invalid"
	}
	return v
}

// auditText is a name from the host for an event: plain and short.
func auditText(v string) string {
	v = termtext.Line(v)
	for len(v) > 128 {
		_, n := utf8.DecodeLastRuneInString(v)
		v = v[:len(v)-n]
	}
	return v
}
