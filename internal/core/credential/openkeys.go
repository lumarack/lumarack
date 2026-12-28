package credential

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"
	"time"

	"github.com/lumarack/lumarack/internal/core/credential/keyfile"
	"github.com/lumarack/lumarack/internal/core/rbac"
)

// Keys that are stored locked with their own passphrase (R0.19, T221). Such a
// key is asked for once and then stays open in memory, for one session of the
// user who opened it, until that session ends, the vault is sealed or
// Lumarack stops. Nothing about it is written: the passphrase never, and that
// a key was opened only as an audit event.

// ActionKeyOpen is the audit action of opening a locked key.
const ActionKeyOpen = "credential.key.open"

var (
	// ErrKeyLocked means that a key is needed whose passphrase nobody gave in
	// this session. No server was asked, so it is no refused login.
	ErrKeyLocked = errors.New("the SSH key is locked: its passphrase was not entered yet")
	// ErrKeyPassphrase is a wrong passphrase for a stored key.
	ErrKeyPassphrase = errors.New("the passphrase does not open the SSH key")
	// ErrKeyTries stops guessing.
	ErrKeyTries = errors.New("too many wrong passphrases for this SSH key; wait a minute")
	// ErrKeyNotLocked refuses to ask for the passphrase of a file without one.
	ErrKeyNotLocked = errors.New("the key file has no passphrase that could be asked for")
	// ErrKeyUnproven means that nobody opened the locked key yet, so its
	// public half is not shown.
	ErrKeyUnproven = errors.New("the locked key was never opened")
)

const (
	// maxOpenKeys bounds the keys one session holds open.
	maxOpenKeys = 100
	// Five wrong passphrases for a key within a minute stop its user.
	keyTries      = 5
	keyTriesEvery = time.Minute
	// sweepEvery is how often ended sessions are looked for.
	sweepEvery = 30 * time.Second
)

// KeySession names the session that opens and uses keys.
type KeySession struct {
	// ID names the session; no secret. A desktop app has one for as long as
	// it runs.
	ID string
	// Alive reports whether it goes on; nil means as long as Lumarack runs.
	Alive func(ctx context.Context) bool
	// OneUser: an app that only one person uses, so that a password typed for
	// a login serves every host with it (T226).
	OneUser bool
	// any stands for every session of the user (WithAnyOpenKey).
	any bool
}

type keySessionKey struct{}

// WithKeySession returns a context whose connections use the keys that s
// opened, and no others.
func WithKeySession(ctx context.Context, s KeySession) context.Context {
	return context.WithValue(ctx, keySessionKey{}, s)
}

// WithAnyOpenKey returns a context whose connections use a key that their user
// has open in any living session: for schedules, and for the alerts of a
// desktop app, which run without a session. A context that names nothing uses
// no opened key.
func WithAnyOpenKey(ctx context.Context) context.Context {
	return context.WithValue(ctx, keySessionKey{}, KeySession{any: true})
}

// KeepKeySession returns ctx with the opened keys that from may use, for work
// that outlives the request that started it.
func KeepKeySession(ctx, from context.Context) context.Context {
	at, _ := from.Value(keySessionKey{}).(KeySession)
	return context.WithValue(ctx, keySessionKey{}, at)
}

// openKeys holds the opened keys. It never prints them.
type openKeys struct {
	mu       sync.Mutex
	sessions map[string]*keyHolder
	tries    map[[2]string][]time.Time // by user and profile
	refusals map[[2]string][]time.Time // of second passwords, the same way
	// running are the tries of second passwords that never worked.
	running map[[2]string][]chan struct{}
}

type keyHolder struct {
	userID string
	alive  func(ctx context.Context) bool
	keys   map[string]openKey // by profile
	// passwords are what servers want after a key (secondpassword.go).
	passwords map[string]*heldPassword
	oneUser   bool
}

type openKey struct {
	revision int
	pem      []byte
}

func newOpenKeys() *openKeys {
	return &openKeys{sessions: map[string]*keyHolder{}, tries: map[[2]string][]time.Time{}, refusals: map[[2]string][]time.Time{}, running: map[[2]string][]chan struct{}{}}
}

func (o *openKeys) String() string   { return "credential.openKeys" }
func (o *openKeys) GoString() string { return o.String() }

// find returns a copy of the opened key of profileID for userID. The context
// names the session, or any of the user's (WithAnyOpenKey).
func (o *openKeys) find(ctx context.Context, userID, profileID string, revision int) ([]byte, bool) {
	for _, h := range o.holders(ctx, userID) {
		o.mu.Lock()
		b, ok := h.copyOf(profileID, revision)
		o.mu.Unlock()
		if ok {
			return b, true
		}
	}
	return nil, false
}

// holders returns what userID has open in the session that ctx names, or in
// each of their living sessions (WithAnyOpenKey).
func (o *openKeys) holders(ctx context.Context, userID string) []*keyHolder {
	at, _ := ctx.Value(keySessionKey{}).(KeySession)
	o.mu.Lock()
	var all []*keyHolder
	alive := map[*keyHolder]func(context.Context) bool{}
	for id, h := range o.sessions {
		if h.userID == userID && (at.any || at.ID != "" && id == at.ID) {
			all = append(all, h)
			alive[h] = h.alive
		}
	}
	o.mu.Unlock()
	if !at.any {
		return all
	}
	// Asked without the lock: it reads the database.
	return slices.DeleteFunc(all, func(h *keyHolder) bool { return alive[h] != nil && !alive[h](ctx) })
}

// holder returns the holder of the session at, for userID. It is called with
// the lock held.
func (o *openKeys) holder(at KeySession, userID string) *keyHolder {
	h := o.sessions[at.ID]
	if h != nil && h.userID != userID {
		h.drop()
		h = nil
	}
	if h == nil {
		h = &keyHolder{userID: userID, keys: map[string]openKey{}, passwords: map[string]*heldPassword{}}
		o.sessions[at.ID] = h
	}
	h.alive, h.oneUser = at.Alive, at.OneUser
	return h
}

// copyOf is called with the lock held. The key of an ended session was
// overwritten and taken out of its holder.
func (h *keyHolder) copyOf(profileID string, revision int) ([]byte, bool) {
	k, ok := h.keys[profileID]
	if !ok || k.revision != revision {
		return nil, false
	}
	return bytes.Clone(k.pem), true
}

func (o *openKeys) put(at KeySession, userID, profileID string, k openKey) error {
	o.mu.Lock()
	defer o.mu.Unlock()
	h := o.holder(at, userID)
	old, have := h.keys[profileID]
	if !have && len(h.keys) >= maxOpenKeys {
		return ErrTooMany
	}
	clear(old.pem)
	h.keys[profileID] = k
	return nil
}

func (h *keyHolder) drop() {
	for id, k := range h.keys {
		clear(k.pem)
		delete(h.keys, id)
	}
	for id, p := range h.passwords {
		p.drop()
		delete(h.passwords, id)
	}
}

// end drops the keys of one session.
func (o *openKeys) end(id string) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if h := o.sessions[id]; h != nil {
		h.drop()
		delete(o.sessions, id)
	}
}

func (o *openKeys) endAll() {
	o.mu.Lock()
	defer o.mu.Unlock()
	for id, h := range o.sessions {
		h.drop()
		delete(o.sessions, id)
	}
}

// sweep drops the keys of sessions that ended by themselves, and old tries.
func (o *openKeys) sweep(ctx context.Context, now time.Time) {
	o.mu.Lock()
	alive := map[string]func(context.Context) bool{}
	for id, h := range o.sessions {
		if h.alive != nil {
			alive[id] = h.alive
		}
	}
	for k, at := range o.tries {
		if len(at) == 0 || now.Sub(at[len(at)-1]) >= keyTriesEvery {
			delete(o.tries, k)
		}
	}
	for k, at := range o.refusals {
		if len(recent(at, now, passwordTriesEvery)) == 0 {
			delete(o.refusals, k)
		}
	}
	o.mu.Unlock()
	for id, ok := range alive {
		if !ok(ctx) && ctx.Err() == nil {
			o.end(id)
		}
	}
}

// try counts one attempt before it is made, so that many at once count too.
func (o *openKeys) try(userID, profileID string, now time.Time) error {
	o.mu.Lock()
	defer o.mu.Unlock()
	k := [2]string{userID, profileID}
	kept := recent(o.tries[k], now, keyTriesEvery)
	if len(kept) >= keyTries {
		o.tries[k] = kept
		return ErrKeyTries
	}
	o.tries[k] = append(kept, now)
	return nil
}

func (o *openKeys) forget(userID, profileID string) {
	o.mu.Lock()
	defer o.mu.Unlock()
	delete(o.tries, [2]string{userID, profileID})
}

// KeyOpen reports whether a connection that actorID makes in ctx could use p:
// p is not locked, or its key is open for them.
func (s *Service) KeyOpen(ctx context.Context, actorID string, p Profile) bool {
	if !p.KeyLocked {
		return true
	}
	b, ok := s.keys.find(ctx, actorID, p.ID, p.Revision)
	clear(b)
	return ok
}

// OpenKey opens the stored key of a profile with its passphrase, for the
// session that ctx names (T221). The caller has checked that actorID may
// connect to a host that this profile is the login of, or of a jump host in
// front of it. Every attempt is audited, never with the passphrase, which
// stays owned by the caller.
func (s *Service) OpenKey(ctx context.Context, actorID, workspaceID, hostID, profileID string, passphrase []byte) error {
	ev := newEvent(ActionKeyOpen, actorID, workspaceID, target(profileID))
	ev.Details["host"] = auditID(hostID)
	name, err := s.openKey(ctx, actorID, workspaceID, hostID, profileID, passphrase)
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

func (s *Service) openKey(ctx context.Context, actorID, workspaceID, hostID, profileID string, passphrase []byte) (name string, err error) {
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
	if p.SecretType != SecretPrivateKey || !p.KeyLocked {
		return p.Name, ErrKeyNotLocked
	}
	if err := s.keys.try(actorID, p.ID, s.now()); err != nil {
		return p.Name, err
	}
	secret, err := s.open(ctx, s.db, p, ref)
	if err != nil {
		return p.Name, err
	}
	defer clear(secret)
	f, err := keyfile.Read(secret)
	if err != nil {
		return p.Name, ErrUnreadable
	}
	defer f.Close()
	k, err := f.Open(passphrase)
	if errors.Is(err, keyfile.ErrPassphrase) || errors.Is(err, keyfile.ErrNeedsPassphrase) {
		return p.Name, ErrKeyPassphrase
	}
	if err != nil {
		return p.Name, ErrUnreadable
	}
	defer k.Clear()
	stored, err := k.PEM()
	if err != nil {
		return p.Name, ErrUnreadable
	}
	if p.KeyUnproven {
		if err := s.proveKey(ctx, actorID, p, secret); err != nil {
			clear(stored)
			return p.Name, err
		}
	}
	// Kept only while the vault is open: sealing it meanwhile dropped every
	// key, and this one would have come after.
	seals := s.seals.Load()
	if _, err := s.open(ctx, s.db, p, ref); err != nil {
		clear(stored)
		return p.Name, err
	}
	if err := s.keys.put(at, actorID, p.ID, openKey{revision: p.Revision, pem: stored}); err != nil {
		clear(stored)
		return p.Name, err
	}
	if s.seals.Load() != seals {
		s.keys.endAll()
		return p.Name, ErrKeyLocked
	}
	s.keys.forget(actorID, p.ID)
	return p.Name, nil
}

// proveKey notes that the locked key of p was opened, so that its public half
// is known to be its own. The same key without a passphrase, if it is still
// kept as the earlier login, goes now.
func (s *Service) proveKey(ctx context.Context, actorID string, p Profile, locked []byte) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("starting transaction: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	res, err := tx.ExecContext(ctx, `UPDATE credential_profiles SET key_unproven = 0
		WHERE workspace_id = ? AND id = ? AND revision = ? AND key_unproven = 1`, p.WorkspaceID, p.ID, p.Revision)
	if err != nil {
		return fmt.Errorf("noting that a key was opened: %w", err)
	}
	if n, err := res.RowsAffected(); err != nil {
		return fmt.Errorf("noting that a key was opened: %w", err)
	} else if n == 0 {
		return nil // changed meanwhile, or opened by somebody else
	}
	dropped, err := s.dropUnlockedCopy(ctx, tx, p, locked)
	if err != nil {
		return err
	}
	ev := newEvent(ActionUpdate, actorID, p.WorkspaceID, target(p.ID))
	ev.Details["name"], ev.Details["changed"], ev.Details["previous_dropped"] = p.Name, []string{"key_proven"}, dropped
	if err := s.audit.AppendTx(ctx, tx, ev); err != nil {
		return fmt.Errorf("writing audit event: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("committing: %w", err)
	}
	return nil
}

// EndKeySession drops the keys opened in a session that ended.
func (s *Service) EndKeySession(id string) { s.keys.end(id) }

// DropOpenKeys drops every opened key. It is called when the vault is sealed.
func (s *Service) DropOpenKeys() {
	s.seals.Add(1)
	s.keys.endAll()
}

// RunKeySweep drops the keys of sessions that end by themselves, until ctx
// ends, and then all of them.
func (s *Service) RunKeySweep(ctx context.Context) {
	t := time.NewTicker(sweepEvery)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			s.keys.endAll()
			return
		case <-t.C:
			s.keys.sweep(ctx, s.now())
		}
	}
}

// KeyFile is what a key file shows before it is stored.
type KeyFile struct {
	Format, Type, Fingerprint, Comment string
	Bits                               int
	// Locked: the file has a passphrase. Opened: it was given, and fits.
	Locked, Opened bool
}

// InspectKey reads a key file that a user is about to store, and stores
// nothing (T220). With the passphrase of a locked file it also proves that
// both fit. Its errors are constants that wrap ErrInvalidPrivateKey.
func InspectKey(data, passphrase []byte) (KeyFile, error) {
	f, err := keyfile.Read(data)
	if err != nil {
		return KeyFile{}, keyFileError(err)
	}
	defer f.Close()
	info := f.Info()
	out := KeyFile{Format: info.Format, Type: info.Type, Bits: info.Bits, Fingerprint: info.Fingerprint, Locked: f.Locked}
	if validComment(f.Comment) {
		out.Comment = f.Comment
	}
	if f.Locked && len(passphrase) == 0 {
		return out, nil
	}
	k, err := f.Open(passphrase)
	if err != nil {
		return KeyFile{}, keyFileError(err)
	}
	k.Clear()
	out.Opened = true
	return out, nil
}

// keyFileError keeps the reason beside the error that refuses a key.
func keyFileError(err error) error { return fmt.Errorf("%w: %w", ErrInvalidPrivateKey, err) }
