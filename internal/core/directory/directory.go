package directory

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/lumarack/lumarack/internal/core/audit"
	"github.com/lumarack/lumarack/internal/core/auth"
	"github.com/lumarack/lumarack/internal/core/rbac"
	"github.com/lumarack/lumarack/internal/core/vault"
)

// Times and limits of the sign-in (T166, T169).
const (
	// RecheckEvery is how often signed-in users are looked up again, and
	// unconfirmedLife how long a session goes on without an answer.
	RecheckEvery    = 5 * time.Minute
	unconfirmedLife = 30 * time.Minute
	// directLife is a session's length without a service account.
	directLife = time.Hour

	failureWindow   = 30 * time.Minute
	maxBindRefusals = 3
	maxAtOnce       = 8
	provisionWindow = time.Hour
	maxProvisions   = 50
	signInTimeout   = 40 * time.Second
	auditTimeout    = 5 * time.Second
)

// Reasons a sign-in is refused, as audited.
const (
	reasonUnknown      = "unknown_user"
	reasonPassword     = "wrong_password"
	reasonPaused       = "paused"
	reasonNotLinked    = "not_linked"
	reasonIncomplete   = "incomplete"
	reasonName         = "name_not_supported"
	ReasonUsername     = "username_not_usable"
	ReasonProvisionCap = "too_many_new_users"
	ReasonDisabledHere = "disabled_here"
)

// Refusal is a refused sign-in. It matches auth.ErrInvalidCredentials unless
// the directory accepted the password.
type Refusal struct {
	// Reason is a constant for the audit log.
	Reason string
	// Accepted: the password was right, but there is no account to use here.
	Accepted bool
}

func (r *Refusal) Error() string { return "directory sign-in refused: " + r.Reason }

// Is makes a refusal that may not say why the usual wrong password.
func (r *Refusal) Is(target error) bool { return target == auth.ErrInvalidCredentials && !r.Accepted }

func refuse(reason string) error { return &Refusal{Reason: reason} }

// Accounts is what the sign-in needs from the auth service.
type Accounts interface {
	ExternalUser(ctx context.Context, identity auth.Identity) (auth.User, error)
	ProvisionExternal(ctx context.Context, identity auth.Identity, username string) (auth.User, error)
	LoginDirectory(ctx context.Context, identity auth.Identity, limits auth.DirectoryLimits, ip string) (auth.LoginResult, error)
	DirectorySessions(ctx context.Context) ([]auth.DirectoryUser, error)
	ConfirmDirectory(ctx context.Context, userID string, identity auth.Identity, recheckBy time.Time) error
	EndDirectorySessions(ctx context.Context, userID, reason string) error
	VerifyPassword(ctx context.Context, userID string, password []byte) error
	LinkOwnIdentity(ctx context.Context, userID, sessionRef string, identity auth.Identity) error
}

// Groups stores what a user has through groups.
type Groups interface {
	ApplyGroups(ctx context.Context, userID string, from rbac.GroupIdentity, a rbac.GroupAnswer) error
	GroupUsers(ctx context.Context, provider string) ([]rbac.GroupUser, error)
	ClearGroups(ctx context.Context, userID, provider string) error
	ClearProvider(ctx context.Context, provider string) error
}

// Vault keeps the service account's password.
type Vault interface {
	PutBoundSecretTx(ctx context.Context, tx *sql.Tx, binding, plaintext []byte) (string, error)
	BoundSecret(ctx context.Context, q vault.Querier, secretID string, binding []byte) ([]byte, error)
	DeleteSecretTx(ctx context.Context, tx *sql.Tx, secretID string) error
}

// AuditLog records changes of the configuration and tests.
type AuditLog interface {
	Append(ctx context.Context, e audit.Event) error
	AppendTx(ctx context.Context, tx *sql.Tx, e audit.Event) error
}

// Deps are what the service needs. Resolver and Dialer default to the
// system's.
type Deps struct {
	DB       *sql.DB
	Accounts Accounts
	Groups   Groups
	Vault    Vault
	Audit    AuditLog
	Log      *slog.Logger
	Resolver Resolver
	Dialer   Dialer
}

// Service signs users in with the directory.
type Service struct {
	Deps
	now func() time.Time
	// failures counts wrong passwords by directory account, refusals those
	// of the service account.
	failures, refusals *tries
	provisions         *tries
	slots              chan struct{}
	// binds are the places for sign-ins of the service account: with two at
	// a time, a password that just stopped working is not sent by everyone.
	binds     chan struct{}
	kick      chan struct{}
	checking  sync.Mutex
	lastCheck atomic.Pointer[Check]
	// accepted is the binding of the saved service account whose password
	// the directory took last.
	accepted atomic.Pointer[string]
}

// New returns the service.
func New(d Deps) *Service {
	if d.Resolver == nil {
		d.Resolver = net.DefaultResolver
	}
	if d.Dialer == nil {
		d.Dialer = &net.Dialer{}
	}
	s := &Service{Deps: d, now: time.Now, slots: make(chan struct{}, maxAtOnce),
		binds: make(chan struct{}, 2), kick: make(chan struct{}, 1)}
	clock := func() time.Time { return s.now() }
	s.failures, s.refusals = newTries(failureWindow, clock), newTries(failureWindow, clock)
	s.provisions = newTries(provisionWindow, clock)
	return s
}

// tries counts attempts by key in a sliding window.
type tries struct {
	window time.Duration
	now    func() time.Time
	mu     sync.Mutex
	at     map[string][]time.Time
}

const maxTryKeys = 100_000

func newTries(window time.Duration, now func() time.Time) *tries {
	return &tries{window: window, now: now, at: map[string][]time.Time{}}
}

func (t *tries) recent(key string, now time.Time) []time.Time {
	list := t.at[key]
	for len(list) > 0 && now.Sub(list[0]) >= t.window {
		list = list[1:]
	}
	if len(list) == 0 {
		delete(t.at, key)
	} else {
		t.at[key] = list
	}
	return list
}

// take counts an attempt unless there were limit already. giveBack takes it
// back, once, when it did not fail.
func (t *tries) take(key string, limit int) (giveBack func(), ok bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	now := t.now()
	if len(t.at) >= maxTryKeys {
		for k := range t.at {
			t.recent(k, now)
		}
	}
	list := t.recent(key, now)
	if len(list) >= limit || len(list) == 0 && len(t.at) >= maxTryKeys {
		return nil, false
	}
	t.at[key] = append(list[:len(list):len(list)], now)
	return sync.OnceFunc(func() {
		t.mu.Lock()
		defer t.mu.Unlock()
		for i, v := range t.at[key] {
			if v.Equal(now) {
				t.at[key] = append(t.at[key][:i:i], t.at[key][i+1:]...)
				break
			}
		}
		if len(t.at[key]) == 0 {
			delete(t.at, key)
		}
	}), true
}

func (t *tries) reset(key string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	delete(t.at, key)
}

// client returns the client of st, with the service account's password from
// the vault. release clears it.
func (s *Service) client(ctx context.Context, st stored) (c *client, release func(), err error) {
	c = &client{cfg: st.Config, resolver: s.Resolver, dialer: s.Dialer, saved: true}
	if st.Bind != BindService {
		return c, func() {}, nil
	}
	if c.secret, err = s.Vault.BoundSecret(ctx, s.DB, st.secretID, st.binding()); err != nil {
		return nil, nil, err
	}
	return c, func() { clear(c.secret) }, nil
}

// service signs the service account in, unless its password was refused so
// often lately that another try could lock it.
func (s *Service) service(ctx context.Context, c *client) (*conn, error) {
	select {
	case s.binds <- struct{}{}:
		defer func() { <-s.binds }()
	case <-ctx.Done():
		return nil, problem(CodeConnect)
	}
	account, place := strings.ToLower(c.cfg.BindDN), string(c.cfg.binding())
	refused := func(err error) bool {
		var p *Problem
		return errors.As(err, &p) && p.Code == CodeBind
	}
	// A password that worked last time does not wait for others in progress.
	if good := s.accepted.Load(); c.saved && good != nil && *good == place {
		cn, err := c.service(ctx)
		if refused(err) {
			s.accepted.Store(nil)
			_, _ = s.refusals.take(account, maxBindRefusals)
		}
		return cn, err
	}
	giveBack, ok := s.refusals.take(account, maxBindRefusals)
	if !ok {
		return nil, problem(CodePaused)
	}
	cn, err := c.service(ctx)
	if !refused(err) {
		giveBack()
	}
	if err == nil && c.saved {
		s.accepted.Store(&place)
	}
	return cn, err
}

// proof is what a right password showed.
type proof struct {
	entry  *entry
	groups []string
}

// prove checks login's password with one bind. A refusal is a *Refusal,
// everything else that goes wrong a *Problem or an error of this server.
func (s *Service) prove(ctx context.Context, st stored, login string, password []byte) (*proof, error) {
	if !validLogin(login) || len(password) == 0 || len(password) > maxSecretBytes || strings.ContainsRune(string(password), 0) {
		return nil, refuse(reasonPassword)
	}
	c, release, err := s.client(ctx, st)
	if err != nil {
		return nil, err
	}
	defer release()
	if st.Bind == BindDirect {
		return s.proveDirect(ctx, c, login, password)
	}
	cn, err := s.service(ctx, c)
	if err != nil {
		return nil, err
	}
	defer cn.close()
	e, err := cn.find(st.loginFilter(login))
	var p *Problem
	if errors.As(err, &p) && p.Code == CodeIncomplete {
		// Answered like a wrong password: another answer would say that the
		// user exists.
		e, err = &entry{off: reasonIncomplete}, nil
	}
	if err != nil {
		return nil, err
	}
	return s.proveEntry(ctx, c, cn, e, password)
}

// proveEntry checks the password of e, found by the service connection cn;
// a nil e is a user there is not. Every refusal makes one bind, so that the
// time does not tell them apart.
func (s *Service) proveEntry(ctx context.Context, c *client, cn *conn, e *entry, password []byte) (*proof, error) {
	user, err := c.open(ctx, cn.server)
	if err != nil {
		return nil, err
	}
	defer user.close()
	no := func(reason string) (*proof, error) {
		nobody := make([]byte, 16)
		_, _ = rand.Read(nobody)
		name := hex.EncodeToString(nobody)
		if _, err := user.bind("CN="+name+","+c.cfg.BaseDN, []byte(name)); err != nil {
			return nil, err
		}
		return nil, refuse(reason)
	}
	if e == nil {
		return no(reasonUnknown)
	}
	if e.off != "" {
		return no(e.off)
	}
	// Counted before the bind, by account and not by the name typed, so that
	// this server cannot lock it in the directory (T166).
	if _, ok := s.failures.take(e.id, c.cfg.MaxFailures); !ok {
		return no(reasonPaused)
	}
	ok, err := user.bind(e.dn, password)
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, refuse(reasonPassword)
	}
	s.failures.reset(e.id)
	groups, err := cn.groups(e)
	if err != nil {
		return nil, err
	}
	return &proof{entry: e, groups: groups}, nil
}

// proveDirect binds as login@suffix, then finds the entry with the user's own
// rights and binds as that, which shows that it is the same account.
//
// Nothing can be looked up first, so failures count by the name typed. Active
// Directory takes two names for one account, the userPrincipalName and
// sAMAccountName@domain, so each gets half of the failures allowed (T166).
func (s *Service) proveDirect(ctx context.Context, c *client, login string, password []byte) (*proof, error) {
	name, suffix, given := strings.Cut(login, "@")
	if given && !strings.EqualFold(suffix, c.cfg.UPNSuffix) || strings.Contains(suffix, "@") || name == "" {
		return nil, refuse(reasonUnknown)
	}
	upn := name + "@" + c.cfg.UPNSuffix
	folded, ok := foldLogin(upn)
	if !ok {
		return nil, refuse(reasonName)
	}
	key := "upn:" + folded
	giveBack, ok := s.failures.take(key, (c.cfg.MaxFailures+1)/2)
	if !ok {
		return nil, refuse(reasonPaused)
	}
	var cn *conn
	var err error
	for _, server := range c.cfg.Servers {
		if cn, err = c.open(ctx, server); err == nil || ctx.Err() != nil {
			break
		}
	}
	if err != nil {
		giveBack() // nothing was sent
		return nil, err
	}
	defer cn.close()
	if ok, err = cn.bind(upn, password); err != nil {
		return nil, err
	}
	if !ok {
		return nil, refuse(reasonPassword)
	}
	s.failures.reset(key)
	upnFilter := "(" + attrUPN + "=" + escape(upn) + ")"
	e, err := cn.find(c.cfg.users("(|" + upnFilter + "(" + attrSAM + "=" + escape(name) + "))"))
	if err != nil {
		return nil, err
	}
	if e == nil {
		return nil, refuse(reasonUnknown)
	}
	if e.off != "" {
		return nil, refuse(e.off)
	}
	if ok, err = cn.bind(e.dn, password); err != nil {
		return nil, err
	}
	if !ok {
		return nil, refuse(reasonUnknown)
	}
	groups, err := cn.groups(e)
	if err != nil {
		return nil, err
	}
	return &proof{entry: e, groups: groups}, nil
}

// enter takes one of the places for connections, or returns ErrBusy.
func (s *Service) enter() (leave func(), err error) {
	select {
	case s.slots <- struct{}{}:
		return func() { <-s.slots }, nil
	default:
		return nil, ErrBusy
	}
}

// Public returns the name of the directory for the sign-in page; on is false
// when the sign-in is off.
func (s *Service) Public(ctx context.Context) (name string, on bool, err error) {
	st, err := s.active(ctx)
	if errors.Is(err, ErrOff) {
		return "", false, nil
	}
	return st.Name, err == nil, err
}

// SignIn checks login's password in the directory and starts the session of
// the account linked to it, or its second step. The caller limits attempts by
// client and name, and audits the outcome.
func (s *Service) SignIn(ctx context.Context, login string, password []byte, ip string) (auth.LoginResult, error) {
	leave, err := s.enter()
	if err != nil {
		return auth.LoginResult{}, err
	}
	defer leave()
	ctx, cancel := context.WithTimeout(ctx, signInTimeout)
	defer cancel()
	st, err := s.active(ctx)
	if err != nil {
		return auth.LoginResult{}, err
	}
	asked := s.now()
	p, err := s.prove(ctx, st, login, password)
	if err != nil {
		return auth.LoginResult{}, err
	}
	identity := st.identity(p.entry)
	user, err := s.account(ctx, st, identity, p.entry)
	if err != nil {
		return auth.LoginResult{}, err
	}
	// Before the session: it must not start with the rights of a group the
	// user has left (T172).
	if err := s.Groups.ApplyGroups(ctx, user.ID, rbac.GroupIdentity(identity), rbac.GroupAnswer{Keys: p.groups, Asked: asked}); err != nil {
		if errors.Is(err, rbac.ErrNotLinked) {
			err = &Refusal{Reason: reasonNotLinked, Accepted: true}
		}
		return auth.LoginResult{}, err
	}
	limits := auth.DirectoryLimits{RecheckBy: asked.Add(unconfirmedLife)}
	if st.Bind == BindDirect {
		limits = auth.DirectoryLimits{Until: asked.Add(directLife)}
		if err := s.rememberLogin(ctx, user.ID, login); err != nil {
			return auth.LoginResult{}, err
		}
	}
	res, err := s.Accounts.LoginDirectory(ctx, identity, limits, ip)
	if err != nil {
		return auth.LoginResult{}, accountRefusal(err)
	}
	// Turned off or replaced since: what ends the sessions then may have run
	// before this one began.
	if now, err := s.active(ctx); err != nil || now.issuer != st.issuer {
		ectx, cancel := context.WithTimeout(context.WithoutCancel(ctx), auditTimeout)
		defer cancel()
		return auth.LoginResult{}, errors.Join(ErrOff, s.Accounts.EndDirectorySessions(ectx, user.ID, "off"),
			s.Groups.ClearGroups(ectx, user.ID, auth.ProviderDirectory))
	}
	return res, nil
}

func (st stored) identity(e *entry) auth.Identity {
	return auth.Identity{Provider: auth.ProviderDirectory, Issuer: st.issuer, Subject: e.id}
}

// account returns the account linked to identity, or makes one when that is
// allowed. A name that is taken is refused, never linked (T168).
func (s *Service) account(ctx context.Context, st stored, identity auth.Identity, e *entry) (auth.User, error) {
	user, err := s.Accounts.ExternalUser(ctx, identity)
	if !errors.Is(err, auth.ErrUnknownIdentity) || !st.Provision {
		return user, accountRefusal(err)
	}
	giveBack, ok := s.provisions.take("all", maxProvisions)
	if !ok {
		return auth.User{}, &Refusal{Reason: ReasonProvisionCap, Accepted: true}
	}
	user, err = s.Accounts.ProvisionExternal(ctx, identity, e.login)
	if err == nil {
		return user, nil
	}
	giveBack()
	if errors.Is(err, auth.ErrIdentityTaken) { // made by a sign-in at the same time
		user, err = s.Accounts.ExternalUser(ctx, identity)
	}
	return user, accountRefusal(err)
}

func accountRefusal(err error) error {
	reason := ""
	switch {
	case errors.Is(err, auth.ErrUnknownIdentity), errors.Is(err, auth.ErrIssuerChanged):
		reason = reasonNotLinked
	case errors.Is(err, auth.ErrDisabled):
		reason = ReasonDisabledHere
	case errors.Is(err, auth.ErrUsernameTaken), errors.Is(err, auth.ErrInvalidUsername):
		reason = ReasonUsername
	default:
		return err
	}
	return &Refusal{Reason: reason, Accepted: true}
}

// Verify checks the directory password of user again; it is an
// auth.DirectoryVerifier.
func (s *Service) Verify(ctx context.Context, user auth.User, password []byte) error {
	if user.External == nil || user.External.Provider != auth.ProviderDirectory {
		return auth.ErrInvalidCredentials
	}
	_, err := s.proveUser(ctx, user, password)
	var r *Refusal
	switch {
	case err == nil, errors.Is(err, vault.ErrSealed):
		return err
	case errors.As(err, &r):
		return auth.ErrInvalidCredentials
	}
	s.Log.Warn("asking the directory about a password", "err", err)
	return auth.ErrDirectoryUnavailable
}

func (s *Service) proveUser(ctx context.Context, user auth.User, password []byte) (*proof, error) {
	leave, err := s.enter()
	if err != nil {
		return nil, err
	}
	defer leave()
	ctx, cancel := context.WithTimeout(ctx, signInTimeout)
	defer cancel()
	st, err := s.active(ctx)
	if err != nil {
		return nil, err
	}
	if user.External.Issuer != st.issuer || len(password) == 0 || len(password) > maxSecretBytes ||
		strings.ContainsRune(string(password), 0) {
		return nil, refuse(reasonPassword)
	}
	if st.Bind == BindDirect {
		// Without a service account the name of the last sign-in is all there
		// is to ask with, never the Lumarack name: that may be somebody
		// else's in the directory. The entry's ID then decides.
		login, err := s.lastLogin(ctx, user.ID)
		if err != nil {
			return nil, err
		}
		p, err := s.prove(ctx, st, login, password)
		if err == nil && p.entry.id != user.External.Subject {
			return nil, refuse(reasonUnknown)
		}
		return p, err
	}
	c, release, err := s.client(ctx, st)
	if err != nil {
		return nil, err
	}
	defer release()
	cn, err := s.service(ctx, c)
	if err != nil {
		return nil, err
	}
	defer cn.close()
	e, err := cn.byID(user.External.Subject)
	if err != nil {
		return nil, err
	}
	return s.proveEntry(ctx, c, cn, e, password)
}

// rememberLogin keeps the name userID signed in with, for lastLogin.
func (s *Service) rememberLogin(ctx context.Context, userID, login string) error {
	if _, err := s.DB.ExecContext(ctx, `INSERT INTO directory_logins (user_id, login) VALUES (?, ?)
		ON CONFLICT (user_id) DO UPDATE SET login = excluded.login`, userID, login); err != nil {
		return fmt.Errorf("keeping the directory name: %w", err)
	}
	return nil
}

func (s *Service) lastLogin(ctx context.Context, userID string) (string, error) {
	var login string
	err := s.DB.QueryRowContext(ctx, `SELECT login FROM directory_logins WHERE user_id = ?`, userID).Scan(&login)
	if errors.Is(err, sql.ErrNoRows) {
		return "", refuse(reasonUnknown)
	}
	if err != nil {
		return "", fmt.Errorf("reading the directory name: %w", err)
	}
	return login, nil
}

// VerifyOwner checks the Lumarack password of a user who is about to Link.
func (s *Service) VerifyOwner(ctx context.Context, userID string, password []byte) error {
	return s.Accounts.VerifyPassword(ctx, userID, password)
}

// Link links userID, signed in with the session sessionRef, to the directory
// account login, whose password they give.
func (s *Service) Link(ctx context.Context, userID, sessionRef, login string, password []byte) error {
	identity, err := s.claim(ctx, login, password)
	if err != nil {
		return err
	}
	return s.Accounts.LinkOwnIdentity(ctx, userID, sessionRef, identity)
}

func (s *Service) claim(ctx context.Context, login string, password []byte) (auth.Identity, error) {
	leave, err := s.enter()
	if err != nil {
		return auth.Identity{}, err
	}
	defer leave()
	ctx, cancel := context.WithTimeout(ctx, signInTimeout)
	defer cancel()
	st, err := s.active(ctx)
	if err != nil {
		return auth.Identity{}, err
	}
	p, err := s.prove(ctx, st, login, password)
	if err != nil {
		return auth.Identity{}, err
	}
	return st.identity(p.entry), nil
}

// Issuer returns the issuer of accounts linked to provider, for an admin who
// links one: only that of the present configuration.
func (s *Service) Issuer(provider string) (string, bool) {
	if provider != auth.ProviderDirectory {
		return "", false
	}
	ctx, cancel := context.WithTimeout(context.Background(), auditTimeout)
	defer cancel()
	st, ok, err := load(ctx, s.DB)
	return st.issuer, ok && err == nil
}
