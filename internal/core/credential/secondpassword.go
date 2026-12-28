package credential

import (
	"bytes"
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/lumarack/lumarack/internal/core/rbac"
)

// Servers that want a password after the key (R0.19, T226). The password is
// typed once and then held in memory with the session's opened keys: until
// the session ends, the vault is sealed or Lumarack stops. It is never
// written anywhere.

// ActionPasswordHold is the audit action of typing such a password.
const ActionPasswordHold = "credential.password.hold" //nolint:gosec // G101: the name of an audit action

// ErrPasswordTries stops a password that servers refused several times before
// it locks the account.
var ErrPasswordTries = errors.New("the servers refused several passwords for this login; wait 15 minutes")

const (
	// maxPasswords bounds the passwords one session holds.
	maxPasswords = 1000
	// Three refusals of a login's second password within 15 minutes stop
	// its user.
	passwordTries      = 3
	passwordTriesEvery = 15 * time.Minute
	// passwordFresh is how long after it worked at a place many connections
	// may send it there at once: it can be changed on the server.
	passwordFresh = time.Minute
)

// PasswordPlace is where a second password goes: a login's user at a server.
type PasswordPlace struct {
	Address
	User string
	// Confirmed is when somebody confirmed the server's key.
	Confirmed time.Time
}

// heldPassword is a password for one login, at one place or everywhere. Its
// fields are guarded by the lock of openKeys.
type heldPassword struct {
	revision int
	secret   []byte
	typed    time.Time
	// key is the host key it was first sent to, for one place.
	key string
	// proven: a server took it. Until then one connection at a time tries it,
	// so that many panes at once cannot lock an account with a typing error.
	// After that one at a time for each place where it has not just worked.
	proven bool
	worked time.Time
	trying map[string]chan struct{} // by place, "" for all
	// unclear: the last connection ended without an answer to it.
	unclear bool
	gone    bool
}

func (*heldPassword) String() string     { return "credential.heldPassword" }
func (p *heldPassword) GoString() string { return p.String() }

func (p *heldPassword) drop() {
	clear(p.secret)
	p.gone = true
}

// loginKey is where a password is held that goes to every host with a login.
// Only an app of one user has one: elsewhere somebody else could send a
// colleague's password to a server of their own (T211).
func loginKey(profileID, user string) string { return profileID + "\x00" + user }

// placeKey is where a password for one place is held.
func placeKey(profileID string, at PasswordPlace) string {
	return fmt.Sprintf("%s\x00%s\x00%s\x00%d", loginKey(profileID, at.User), at.Endpoint, at.host(), at.Port)
}

// HoldPassword keeps password, which a server wants after the key of
// profileID, for the session that ctx names. at is where the user was asked
// for it. The caller has checked that the login belongs there. The password
// stays owned by the caller.
func (s *Service) HoldPassword(ctx context.Context, actorID, workspaceID, hostID, profileID string, at PasswordPlace, password []byte) error {
	ev := newEvent(ActionPasswordHold, actorID, workspaceID, target(profileID))
	ev.Details["host"], ev.Details["endpoint"] = auditID(hostID), auditID(at.Endpoint)
	name, err := s.holdPassword(ctx, actorID, workspaceID, hostID, profileID, at, password)
	if name != "" {
		ev.Details["name"] = name
	}
	if err != nil {
		return s.auditFailure(ctx, ev, err)
	}
	if err := s.audit.Append(ctx, ev); err != nil {
		if at, ok := ctx.Value(keySessionKey{}).(KeySession); ok {
			s.keys.end(at.ID)
		}
		return fmt.Errorf("writing audit event: %w", err)
	}
	return nil
}

func (s *Service) holdPassword(ctx context.Context, actorID, workspaceID, hostID, profileID string, to PasswordPlace, password []byte) (name string, err error) {
	err = rbac.CheckHost(ctx, s.authz, actorID, rbac.PermConnect, workspaceID, hostID)
	if err != nil && !errors.Is(err, rbac.ErrForbidden) && !errors.Is(err, rbac.ErrNotMember) {
		return "", fmt.Errorf("authorizing: %w", err)
	}
	if err != nil {
		return "", err
	}
	at, ok := ctx.Value(keySessionKey{}).(KeySession)
	if !ok || at.ID == "" {
		return "", ErrKeyLocked
	}
	p, ref, err := profileRow(ctx, s.db, workspaceID, profileID)
	if err != nil {
		return "", err
	}
	if p.Kind != KindSSH || p.SecretType != SecretPrivateKey {
		return p.Name, ErrWrongKind
	}
	if !validPassword(password) {
		return p.Name, ErrInvalidPassword
	}
	if s.keys.refusedOften(actorID, p.ID, s.now()) {
		return p.Name, ErrPasswordTries
	}
	// Kept only while the vault is open, as an opened key.
	seals := s.seals.Load()
	secret, err := s.open(ctx, s.db, p, ref)
	if err != nil {
		return p.Name, err
	}
	clear(secret)
	if err := s.keys.putPassword(at, actorID, p.ID, to, &heldPassword{revision: p.Revision, secret: bytes.Clone(password), typed: s.now()}); err != nil {
		return p.Name, err
	}
	if s.seals.Load() != seals {
		s.keys.endAll()
		return p.Name, ErrKeyLocked
	}
	return p.Name, nil
}

// SecondPassword returns a copy of the password that actorID typed for the
// login p, to be sent to the server at to, which proved to.Key and took the
// login's key. ok is false when none is held for it. done must be called once
// with what the server said, or with neither when nobody knows; it reports
// whether the password is still held.
func (s *Service) SecondPassword(ctx context.Context, actorID string, p Profile, to PasswordPlace) (password []byte, done func(accepted, refused bool) (kept bool), ok bool) {
	for _, h := range s.keys.holders(ctx, actorID) {
		if password, done, ok = s.keys.takePassword(ctx, h, actorID, p, to, s.now); ok {
			return password, done, true
		}
	}
	return nil, nil, false
}

func (o *openKeys) putPassword(at KeySession, userID, profileID string, to PasswordPlace, p *heldPassword) error {
	o.mu.Lock()
	defer o.mu.Unlock()
	h, key := o.holder(at, userID), placeKey(profileID, to)
	h.dropPassword(key)
	if h.oneUser {
		key = loginKey(profileID, to.User)
		h.dropPassword(key)
	}
	if len(h.passwords) >= maxPasswords {
		p.drop()
		return ErrTooMany
	}
	p.trying = map[string]chan struct{}{}
	h.passwords[key] = p
	return nil
}

// dropPassword is called with the lock held.
func (h *keyHolder) dropPassword(key string) {
	if p := h.passwords[key]; p != nil {
		p.drop()
		delete(h.passwords, key)
	}
}

// passwordFor finds what may be sent to a place: the password that belongs
// there, or in an app of one user the login's, if the server's key was
// confirmed before it was typed. For a newer server it is asked for again, so
// that nobody can add one that gets it without a question (T211). It is called
// with the lock held.
func (h *keyHolder) passwordFor(p Profile, to PasswordPlace) (*heldPassword, string) {
	fits := func(held *heldPassword) bool { return held != nil && !held.gone && held.revision == p.Revision }
	key := placeKey(p.ID, to)
	if held := h.passwords[key]; fits(held) && (held.key == "" || held.key == to.Key) {
		return held, key
	}
	key = loginKey(p.ID, to.User)
	if held := h.passwords[key]; h.oneUser && fits(held) && !to.Confirmed.IsZero() && !to.Confirmed.After(held.typed) {
		return held, key
	}
	return nil, ""
}

// takePassword waits while another connection tries the same password.
func (o *openKeys) takePassword(ctx context.Context, h *keyHolder, userID string, p Profile, to PasswordPlace, now func() time.Time) ([]byte, func(accepted, refused bool) bool, bool) {
	place, account := placeKey(p.ID, to), [2]string{userID, p.ID}
	for ctx.Err() == nil {
		o.mu.Lock()
		held, key := h.passwordFor(p, to)
		if held == nil || !held.proven && len(recent(o.refusals[account], now(), passwordTriesEvery)) >= passwordTries {
			o.mu.Unlock()
			return nil, nil, false
		}
		turn := place
		if !held.proven {
			turn = ""
		}
		wait, running := held.trying[turn], o.running[account]
		// Tries of different passwords at once count before they are answered.
		if wait == nil && !held.proven && len(running) > 0 && len(recent(o.refusals[account], now(), passwordTriesEvery))+len(running) >= passwordTries {
			wait = running[0]
		}
		if wait != nil {
			o.mu.Unlock()
			select {
			case <-wait:
			case <-ctx.Done():
			}
			continue
		}
		if key == place {
			held.key = to.Key
		}
		var trying chan struct{}
		if key != place || !held.proven || now().Sub(held.worked) > passwordFresh {
			trying = make(chan struct{})
			held.trying[turn] = trying
			if turn == "" {
				o.running[account] = append(running, trying)
			}
		}
		secret := bytes.Clone(held.secret)
		o.mu.Unlock()
		return secret, func(accepted, refused bool) bool {
			o.mu.Lock()
			defer o.mu.Unlock()
			if trying != nil {
				delete(held.trying, turn)
				close(trying)
				if left := slices.DeleteFunc(o.running[account], func(c chan struct{}) bool { return c == trying }); len(left) > 0 {
					o.running[account] = left
				} else {
					delete(o.running, account)
				}
			}
			if accepted {
				h.accepted(held, key, place, to.Key, now())
				return true
			}
			// Without an answer it may have been wrong: one that never worked is
			// not tried again, and one that did only once more.
			if !refused && held.proven && !held.unclear {
				held.unclear = true
				return true
			}
			if !held.gone { // counted once, however many connections had it
				o.refusals[account] = append(recent(o.refusals[account], now(), passwordTriesEvery), now())
				h.refused(held, key, place, p.ID)
			}
			return false
		}, true
	}
	return nil, nil, false
}

// accepted notes that the server at place took held, and keeps it for that
// place, so that another host's password for the same login does not replace
// it. It is called with the lock held.
func (h *keyHolder) accepted(held *heldPassword, key, place, hostKey string, now time.Time) {
	held.proven, held.unclear, held.worked = true, false, now
	if key != place && !held.gone && (h.passwords[place] != nil || len(h.passwords) < maxPasswords) {
		h.dropPassword(place)
		h.passwords[place] = &heldPassword{revision: held.revision, secret: bytes.Clone(held.secret), typed: held.typed, key: hostKey,
			proven: true, worked: now, trying: map[string]chan struct{}{}}
	}
}

// refused forgets held. Where it had worked before it was changed, so every
// copy of it goes. It is called with the lock held.
func (h *keyHolder) refused(held *heldPassword, key, place, profileID string) {
	if h.oneUser && key == place {
		for k, p := range h.passwords {
			if strings.HasPrefix(k, profileID+"\x00") && p != held && subtle.ConstantTimeCompare(p.secret, held.secret) == 1 {
				h.dropPassword(k)
			}
		}
	}
	if h.passwords[key] == held {
		delete(h.passwords, key)
	}
	held.drop()
}

// refusedOften reports whether servers refused too many passwords for a login.
func (o *openKeys) refusedOften(userID, profileID string, now time.Time) bool {
	o.mu.Lock()
	defer o.mu.Unlock()
	return len(recent(o.refusals[[2]string{userID, profileID}], now, passwordTriesEvery)) >= passwordTries
}

// recent returns the times in at that are younger than d.
func recent(at []time.Time, now time.Time, d time.Duration) []time.Time {
	var kept []time.Time
	for _, t := range at {
		if now.Sub(t) < d {
			kept = append(kept, t)
		}
	}
	return kept
}
