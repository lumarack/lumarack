package auth

import (
	"context"
	"fmt"
)

// LocalUsername is the one account of a desktop install (T8.D1).
const LocalUsername = "local"

// SetupLocal is first-run setup for the desktop: it initializes the vault
// with passphrase and creates LocalUsername as the first instance admin,
// without a password, so the account can never log in by password. The
// first-admin event records the actor "desktop". It works once, like Setup.
//
// Only a desktop shell calls it: on desktop, the Windows logon of the user
// running the process authenticates them (T8.D1 Decision 4). The server
// never calls it.
func (s *Service) SetupLocal(ctx context.Context, passphrase []byte) (User, error) {
	s.setupRun.Lock()
	defer s.setupRun.Unlock()
	if done, err := s.SetupComplete(ctx); err != nil {
		return User{}, err
	} else if done {
		return User{}, ErrSetupDone
	}
	// The vault step is idempotent (see VaultSetup), so a setup that fails
	// after it can be retried with the same passphrase.
	if err := s.vaultSetup(ctx, passphrase); err != nil {
		return User{}, fmt.Errorf("initializing vault: %w", err)
	}
	user, err := s.createUser(ctx, NewUser{Username: LocalUsername, InstanceAdmin: true, passwordless: true}, true, "desktop")
	if err != nil {
		return User{}, err
	}
	s.setupDone.Store(true)
	s.clearSetupToken()
	return user, nil
}

// LocalSession starts a session for the desktop's local account without a
// password and returns its token. It fails with ErrNotFound until SetupLocal
// has run, and for an account that has a password (a database set up by
// the server).
//
// Only a desktop shell calls it, and keeps the token in its own memory
// (T8.D1 Decision 4). The server never calls it: on the server, sessions
// start only from Login, CompleteSetup and ChangePassword.
func (s *Service) LocalSession(ctx context.Context) (string, Session, error) {
	user, err := s.LocalUser(ctx)
	if err != nil {
		return "", Session{}, err
	}
	return s.startSession(ctx, user, "desktop")
}

// LocalUser returns the desktop's local account, with the same checks as
// LocalSession: it fails with ErrNotFound until SetupLocal has run, and for
// an account that has a password or is no instance admin.
func (s *Service) LocalUser(ctx context.Context) (User, error) {
	user, hash, err := s.userWhere(ctx, `username = ?`, LocalUsername)
	if err != nil {
		return User{}, err
	}
	if hash != "" || !user.InstanceAdmin {
		return User{}, ErrNotFound
	}
	return user, nil
}
