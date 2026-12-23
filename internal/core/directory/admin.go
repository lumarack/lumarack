package directory

import (
	"context"
	"errors"
	"strings"
	"unicode/utf8"

	"github.com/go-ldap/ldap/v3"

	"github.com/lumarack/lumarack/internal/core/audit"
)

func escape(v string) string { return ldap.EscapeFilter(v) }

// CodePaused means the service account's password was refused several times, so
// it is not tried for a while.
const CodePaused = "account_paused"

// Step is one part of a connection test.
type Step struct {
	// Name is one of the Step constants, Server the one asked, if the step is
	// about one.
	Name   string `json:"name"`
	Server string `json:"server,omitempty"`
	// Problem is a Problem code, a reason of a refusal, or empty.
	Problem string `json:"problem"`
}

// The steps of a test.
const (
	StepConnect  = "connect"
	StepAccount  = "account"
	StepBase     = "base"
	StepUser     = "user"
	StepPassword = "password"
	StepGroups   = "groups"
)

// TestResult is the outcome of a connection test.
type TestResult struct {
	Steps []Step `json:"steps"`
	// User is the entry found for the user name given.
	User *Found `json:"user"`
	// Groups are the keys of that user's groups.
	Groups []string `json:"-"`
}

// Found is an entry of the directory.
type Found struct {
	// ID is the stable ID an account is linked to.
	ID    string `json:"id"`
	Login string `json:"login"`
	Name  string `json:"name"`
	DN    string `json:"dn"`
	// Off says why the directory lets them in nowhere.
	Off string `json:"off"`
}

func found(e *entry) *Found {
	return &Found{ID: e.id, Login: display(e.login), Name: e.display, DN: display(e.dn), Off: e.off}
}

// Test tries ch, which need not be saved, for an instance admin: every
// server, the service account, and, with login, a user, their password if
// given, and their groups. A wrong password counts like one at a sign-in.
func (s *Service) Test(ctx context.Context, actorID string, ch Change, login string, password []byte) (TestResult, error) {
	res, err := s.test(ctx, ch, login, password)
	if err != nil {
		return TestResult{}, s.refused(ctx, actorID, ActionTest, err)
	}
	ev := audit.Event{UserID: actorID, Target: "directory", Action: ActionTest, Result: "success",
		Details: map[string]any{"servers": clip(strings.Join(ch.Servers, " ")), "with_user": login != "", "with_password": len(password) > 0}}
	for _, st := range res.Steps {
		if st.Problem != "" {
			ev.Result = "failure"
			ev.Details["reason"], ev.Details["step"] = st.Problem, st.Name
			break
		}
	}
	actx, cancel := context.WithTimeout(context.WithoutCancel(ctx), auditTimeout)
	defer cancel()
	if err := s.Audit.Append(actx, ev); err != nil {
		return TestResult{}, err
	}
	return res, nil
}

func (s *Service) test(ctx context.Context, ch Change, login string, password []byte) (TestResult, error) {
	cfg, err := ch.check()
	if err != nil {
		return TestResult{}, err
	}
	if len(ch.Secret) > maxSecretBytes || !utf8.Valid(ch.Secret) || strings.ContainsRune(string(ch.Secret), 0) {
		return TestResult{}, invalid("the service account's password")
	}
	if login != "" && !validLogin(login) {
		return TestResult{}, invalid("the user name")
	}
	leave, err := s.enter()
	if err != nil {
		return TestResult{}, err
	}
	defer leave()
	ctx, cancel := context.WithTimeout(ctx, signInTimeout)
	defer cancel()
	c := &client{cfg: cfg, secret: ch.Secret, resolver: s.Resolver, dialer: s.Dialer}
	if cfg.Bind == BindService && len(ch.Secret) == 0 {
		// The stored password, if it was entered for exactly this place.
		st, ok, err := load(ctx, s.DB)
		if err != nil {
			return TestResult{}, err
		}
		if !ok || st.secretID == "" || string(st.binding()) != string(cfg.binding()) {
			return TestResult{}, invalid("the service account's password")
		}
		if c.secret, err = s.Vault.BoundSecret(ctx, s.DB, st.secretID, cfg.binding()); err != nil {
			return TestResult{}, err
		}
		defer clear(c.secret)
	}
	var res TestResult
	step := func(name, server string, err error) (bool, error) {
		st := Step{Name: name, Server: server}
		var p *Problem
		var r *Refusal
		switch {
		case err == nil:
		case errors.As(err, &p):
			st.Problem = p.Code
		case errors.As(err, &r):
			st.Problem = r.Reason
		default:
			return false, err
		}
		res.Steps = append(res.Steps, st)
		return st.Problem == "", nil
	}
	reached := false
	for _, server := range cfg.Servers {
		cn, err := c.open(ctx, server)
		if err == nil {
			cn.close()
		}
		ok, err := step(StepConnect, server, err)
		if err != nil {
			return TestResult{}, err
		}
		reached = reached || ok
	}
	if !reached {
		return res, nil
	}
	if cfg.Bind == BindDirect {
		if login == "" || len(password) == 0 {
			return res, nil
		}
		p, err := s.proveDirect(ctx, c, login, password)
		if ok, err := step(StepPassword, "", err); err != nil || !ok {
			return res, err
		}
		res.User, res.Groups = found(p.entry), p.groups
		return res, nil
	}
	cn, err := s.service(ctx, c)
	if ok, err := step(StepAccount, "", err); err != nil || !ok {
		return res, err
	}
	defer cn.close()
	for _, base := range []string{cfg.BaseDN, cfg.groupBase()} {
		list, err := cn.search(base, ldap.ScopeBaseObject, "(objectClass=*)", 1, "1.1")
		if err == nil && len(list) == 0 {
			err = problem(CodeNoBase)
		}
		if ok, err := step(StepBase, base, err); err != nil || !ok {
			return res, err
		}
		if cfg.groupBase() == cfg.BaseDN {
			break
		}
	}
	if login == "" {
		return res, nil
	}
	e, err := cn.find(cfg.loginFilter(login))
	if err == nil && e == nil {
		err = refuse(reasonUnknown)
	}
	if ok, err := step(StepUser, "", err); err != nil || !ok {
		return res, err
	}
	res.User = found(e)
	if len(password) > 0 {
		_, err := s.proveEntry(ctx, c, cn, e, password)
		if ok, err := step(StepPassword, "", err); err != nil || !ok {
			return res, err
		}
	}
	res.Groups, err = cn.groups(e)
	_, err = step(StepGroups, "", err)
	return res, err
}

// admin opens the service account's connection of the saved configuration,
// also while the sign-in is off.
func (s *Service) admin(ctx context.Context, fn func(cn *conn) error) error {
	leave, err := s.enter()
	if err != nil {
		return err
	}
	defer leave()
	ctx, cancel := context.WithTimeout(ctx, signInTimeout)
	defer cancel()
	st, ok, err := load(ctx, s.DB)
	if err != nil {
		return err
	}
	if !ok {
		return ErrOff
	}
	if st.Bind != BindService {
		return ErrNeedsAccount
	}
	c, release, err := s.client(ctx, st)
	if err != nil {
		return err
	}
	defer release()
	cn, err := s.service(ctx, c)
	if err != nil {
		return err
	}
	defer cn.close()
	return fn(cn)
}

// FindUser looks login up for an admin who links an account; nil when there
// is none, or more than one.
func (s *Service) FindUser(ctx context.Context, login string) (*Found, error) {
	if !validLogin(login) {
		return nil, invalid("the user name")
	}
	var out *Found
	err := s.admin(ctx, func(cn *conn) error {
		e, err := cn.find(cn.cfg.loginFilter(login))
		if e != nil {
			out = found(e)
		}
		return err
	})
	return out, err
}

// FindGroups lists groups whose name contains text, for a mapping.
func (s *Service) FindGroups(ctx context.Context, name string) ([]Group, error) {
	name = strings.TrimSpace(name)
	if len(name) < 2 || !text(name, 100) {
		return nil, invalid("the group name")
	}
	var out []Group
	err := s.admin(ctx, func(cn *conn) error {
		var err error
		out, err = cn.findGroups(name)
		return err
	})
	return out, err
}
