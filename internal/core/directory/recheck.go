package directory

import (
	"context"
	"errors"
	"time"

	"github.com/lumarack/lumarack/internal/core/auth"
	"github.com/lumarack/lumarack/internal/core/rbac"
	"github.com/lumarack/lumarack/internal/core/vault"
)

const (
	codeSealed = "sealed"
	codeFailed = "failed"
	// reuseConn is how long one connection serves a recheck of many users;
	// it must end before connLife does.
	reuseConn = connLife / 2
	// recheckTimeout bounds one round.
	recheckTimeout = 4 * time.Minute
	// maxLost is how many lost connections one round goes on after.
	maxLost = 3
)

// Run rechecks the signed-in users every RecheckEvery, and after Kick, until
// ctx ends.
func (s *Service) Run(ctx context.Context) {
	ticker := time.NewTicker(RecheckEvery)
	defer ticker.Stop()
	for {
		s.Recheck(ctx)
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		case <-s.kick:
		}
	}
}

// Kick asks for a recheck now, for example after a group mapping changed.
func (s *Service) Kick() {
	select {
	case s.kick <- struct{}{}:
	default:
	}
}

// Recheck asks the directory about every user with a session it opened, and
// about the signed-in others with rights through its groups (T169). One who is gone, disabled, expired or outside the search loses
// those sessions and the rights of their groups; the others get their groups
// as they are now. Without an answer nothing changes, and the sessions end
// by themselves after half an hour.
func (s *Service) Recheck(ctx context.Context) {
	s.checking.Lock()
	defer s.checking.Unlock()
	ctx, cancel := context.WithTimeout(ctx, recheckTimeout)
	defer cancel()
	n, asked, err := s.recheck(ctx)
	if !asked && err == nil {
		return
	}
	c := &Check{At: s.now().UTC(), Users: n}
	if err != nil {
		var p *Problem
		switch {
		case errors.As(err, &p):
			c.Problem = p.Code
		case errors.Is(err, vault.ErrSealed):
			c.Problem = codeSealed
		default:
			c.Problem = codeFailed
		}
		s.Log.Warn("rechecking directory users", "err", err)
	}
	s.lastCheck.Store(c)
}

// recheck returns how many users were confirmed or ended, and whether there
// was anyone to ask about.
func (s *Service) recheck(ctx context.Context) (n int, asked bool, err error) {
	users, err := s.signedIn(ctx)
	if err != nil || len(users) == 0 {
		return 0, false, err
	}
	st, err := s.active(ctx)
	if errors.Is(err, ErrOff) {
		return 0, false, s.end(ctx, "off")
	}
	if err != nil {
		return 0, false, err
	}
	if st.Bind == BindDirect {
		return 0, false, nil // these sessions have a fixed end
	}
	c, release, err := s.client(ctx, st)
	if err != nil {
		return 0, true, err
	}
	defer release()
	var (
		cn     *conn
		opened time.Time
		failed error
		lost   int
	)
	defer func() {
		if cn != nil {
			cn.close()
		}
	}()
	for _, u := range users {
		if u.Identity.Provider != auth.ProviderDirectory || u.Identity.Issuer != st.issuer {
			if err := s.drop(ctx, u.UserID, "unlinked"); err != nil {
				return n, true, err
			}
			continue
		}
		if cn != nil && time.Since(opened) > reuseConn {
			cn.close()
			cn = nil
		}
		if cn == nil {
			if cn, err = s.service(ctx, c); err != nil {
				return n, true, err
			}
			opened = time.Now()
		}
		before := s.now()
		err := s.recheckUser(ctx, cn, u, before)
		var p *Problem
		switch {
		case err == nil:
			n++
		case errors.As(err, &p) && p.Code != CodeConnect && p.Code != CodeSlow:
			// This one user cannot be read; the others may.
			failed = err
		case errors.As(err, &p) && ctx.Err() == nil && lost < maxLost:
			// Perhaps it was this user's answer that broke the connection.
			failed = err
			lost++
			cn.close()
			cn = nil
		default:
			return n, true, err
		}
	}
	return n, true, failed
}

// signedIn lists whom to ask about: first those whose session ends soonest
// without an answer.
func (s *Service) signedIn(ctx context.Context) ([]auth.DirectoryUser, error) {
	users, err := s.Accounts.DirectorySessions(ctx)
	if err != nil {
		return nil, err
	}
	others, err := s.Groups.GroupUsers(ctx, auth.ProviderDirectory)
	if err != nil {
		return nil, err
	}
	seen := make(map[string]bool, len(users))
	for _, u := range users {
		seen[u.UserID] = true
	}
	for _, u := range others {
		if !seen[u.UserID] {
			users = append(users, auth.DirectoryUser{UserID: u.UserID, Identity: auth.Identity(u.GroupIdentity)})
		}
	}
	return users, nil
}

func (s *Service) recheckUser(ctx context.Context, cn *conn, u auth.DirectoryUser, before time.Time) error {
	e, err := cn.byID(u.Identity.Subject)
	switch {
	case err != nil:
		return err
	case e == nil:
		return s.drop(ctx, u.UserID, "missing")
	case e.off != "":
		return s.drop(ctx, u.UserID, e.off)
	}
	groups, err := cn.groups(e)
	if err != nil {
		return err
	}
	err = s.Groups.ApplyGroups(ctx, u.UserID, rbac.GroupIdentity(u.Identity), rbac.GroupAnswer{Keys: groups, Asked: before})
	if errors.Is(err, rbac.ErrNotLinked) {
		return s.drop(ctx, u.UserID, "unlinked")
	}
	if err != nil {
		return err
	}
	// Turned off or replaced meanwhile: what cleared the rights then may have
	// run before they were written here.
	if now, err := s.active(ctx); errors.Is(err, ErrOff) || err == nil && now.issuer != u.Identity.Issuer {
		return s.drop(context.WithoutCancel(ctx), u.UserID, "off")
	}
	return s.Accounts.ConfirmDirectory(ctx, u.UserID, u.Identity, before.Add(unconfirmedLife))
}

// drop ends a user's directory sessions and the rights of their groups.
func (s *Service) drop(ctx context.Context, userID, reason string) error {
	return errors.Join(s.Accounts.EndDirectorySessions(ctx, userID, reason),
		s.Groups.ClearGroups(ctx, userID, auth.ProviderDirectory))
}
