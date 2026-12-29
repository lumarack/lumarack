// Package login enters, tries and assigns the logins of hosts (R0.13,
// T154–T161). A login is an ordinary credential profile: this package joins
// the credential and inventory services so that a profile and its assignment
// are one change, and never stores or returns a secret itself.
package login

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/lumarack/lumarack/internal/core/credential"
	"github.com/lumarack/lumarack/internal/core/inventory"
	"github.com/lumarack/lumarack/internal/core/org"
	"github.com/lumarack/lumarack/internal/core/rbac"
	"github.com/lumarack/lumarack/internal/core/sshx"
)

// ErrInvalid refuses a login that names both a stored profile and a new one,
// or neither.
var ErrInvalid = errors.New("give either a stored credential profile or a new login")

// maxNameBytes is the longest profile name.
const maxNameBytes = 128

// vncTimeout bounds a VNC server's answer to a test.
const vncTimeout = 10 * time.Second

// Credentials is what the service needs from the credential service.
type Credentials interface {
	CreateProfileTx(ctx context.Context, tx *sql.Tx, actorID, workspaceID string, in credential.NewProfile,
		details map[string]any) (credential.Profile, error)
	Profile(ctx context.Context, workspaceID, profileID string) (credential.Profile, error)
}

// Inventory is what the service needs from the inventory service, which
// checks the rights to edit the host and to assign a profile.
type Inventory interface {
	CreateHostSetup(ctx context.Context, actorID, workspaceID string, in inventory.HostSetup) (inventory.CreatedHost, error)
	SetHostLogin(ctx context.Context, actorID, workspaceID, hostID string, c inventory.LoginChange) error
}

// The testers try a login on a device without saving it.
type (
	// SSH tries one on an SSH endpoint.
	SSH interface {
		TestLogin(ctx context.Context, actorID, workspaceID, hostID, endpointID string, login credential.Credential) error
	}
	// BMC tries one over Redfish.
	BMC interface {
		TestLogin(ctx context.Context, actorID, workspaceID, hostID, endpointID string, login credential.Credential) error
	}
	// VNC tries a password on a VNC endpoint.
	VNC interface {
		TestLogin(ctx context.Context, actorID, workspaceID, hostID, endpointID string, password []byte, unverified bool,
			timeout time.Duration) error
	}
)

// Keys adds a public key to the login user of a host (R0.14).
type Keys interface {
	PlanKeyInstall(ctx context.Context, actorID, workspaceID, hostID, endpointID string) (sshx.KeyPlan, error)
	InstallKey(ctx context.Context, actorID, workspaceID, hostID, endpointID string, in sshx.KeyInstall) (sshx.KeyInstalled, error)
}

// Authorizer is the rbac service.
type Authorizer interface {
	Authorize(ctx context.Context, userID string, perm rbac.Permission, workspaceID string) error
}

// Service joins them. A nil tester refuses its kind.
type Service struct {
	Creds Credentials
	Inv   Inventory
	Authz Authorizer
	SSH   SSH
	BMC   BMC
	VNC   VNC
	Keys  Keys
	// Typed confirms where a password goes that was typed for a host (R0.17,
	// T211); nil leaves that to an admin.
	Typed func(ctx context.Context, actorID, workspaceID, hostID, profileID string) error

	// generate lets one key be made at a time: an RSA key takes seconds of
	// a processor.
	generate sync.Mutex
}

// Login is a login to assign: ProfileID names a stored one, or New holds one
// to store. A new one without a name is named after its user and host.
type Login struct {
	ProfileID string
	New       *credential.NewProfile
}

// Setup is a login entered with a new host.
type Setup struct {
	Login
	Kind      credential.Kind
	ForFolder bool
	// Endpoint is the index of the VNC endpoint it is for.
	Endpoint int
}

// CreateHost creates a host with its logins, all or nothing (T154). The
// caller owns the secrets and clears them.
func (s *Service) CreateHost(ctx context.Context, actorID, workspaceID string, in inventory.HostSetup, logins []Setup) (inventory.CreatedHost, error) {
	defer func() {
		for _, l := range logins {
			if l.New != nil {
				l.New.Clear()
			}
		}
	}()
	var made []string
	for _, l := range logins {
		mk, err := s.maker(ctx, actorID, workspaceID, l.Kind, l.Login, &made)
		if err != nil {
			return inventory.CreatedHost{}, err
		}
		in.Logins = append(in.Logins, inventory.SetupLogin{Kind: string(l.Kind), ForFolder: l.ForFolder, Endpoint: l.Endpoint, Make: mk})
	}
	out, err := s.Inv.CreateHostSetup(ctx, actorID, workspaceID, in)
	if err == nil {
		s.typed(ctx, actorID, workspaceID, out.Host.ID, made)
	}
	return out, err
}

// Change assigns a login to an existing host.
type Change struct {
	// Login is the login to assign; empty takes the host's own away, so that
	// it inherits its folder's.
	Login
	Kind       credential.Kind
	EndpointID string
	ForFolder  bool
	Unverified bool
}

// Set assigns c to a host, or to its folder, in one transaction with the
// profile it stores (T154).
func (s *Service) Set(ctx context.Context, actorID, workspaceID, hostID string, c Change) error {
	ch := inventory.LoginChange{Kind: string(c.Kind), EndpointID: c.EndpointID, ForFolder: c.ForFolder, Unverified: c.Unverified}
	var made []string
	if c.ProfileID != "" || c.New != nil {
		if c.New != nil {
			defer c.New.Clear()
		}
		mk, err := s.maker(ctx, actorID, workspaceID, c.Kind, c.Login, &made)
		if err != nil {
			return err
		}
		ch.Make = mk
	}
	err := s.Inv.SetHostLogin(ctx, actorID, workspaceID, hostID, ch)
	if err == nil {
		s.typed(ctx, actorID, workspaceID, hostID, made)
	}
	return err
}

// typed confirms the host's addresses for the logins that were typed for it.
// If that fails, an admin is asked to confirm them, as for a stored login.
func (s *Service) typed(ctx context.Context, actorID, workspaceID, hostID string, profiles []string) {
	for _, id := range profiles {
		if s.Typed != nil {
			_ = s.Typed(ctx, actorID, workspaceID, hostID, id)
		}
	}
}

// maker checks l and returns what gives its profile inside the transaction.
// A key to generate is made here, before the database is locked, and only
// for an actor who may store it. A login that may not or cannot be stored is
// refused by what is returned, so that the inventory service, which checks
// the rights again, records the refusal. made collects the new profiles.
func (s *Service) maker(ctx context.Context, actorID, workspaceID string, kind credential.Kind, l Login,
	made *[]string) (inventory.MakeLogin, error) {
	if (l.ProfileID != "") == (l.New != nil) {
		return nil, ErrInvalid
	}
	if l.ProfileID != "" {
		return func(ctx context.Context, _ *sql.Tx, _, _ string) (string, string, error) {
			// Read outside the transaction, for the user name only: the
			// assignment checks inside it that the profile is of the
			// workspace and of the kind.
			p, err := s.Creds.Profile(ctx, workspaceID, l.ProfileID)
			if errors.Is(err, credential.ErrNotFound) || err == nil && p.Kind != kind {
				return "", "", &org.SettingError{Key: string(kind) + "_credential_profile", Err: org.ErrUnknownRef}
			}
			if err != nil {
				return "", "", err
			}
			return p.ID, p.Username, nil
		}, nil
	}
	l.New.Kind = kind
	err := s.Authz.Authorize(ctx, actorID, rbac.PermManageCredentials, workspaceID)
	if err == nil {
		err = s.prepare(l.New)
	}
	if err != nil {
		if r := credential.Refusal(err); r != nil {
			err = &inventory.LoginError{Err: r}
		}
		return func(context.Context, *sql.Tx, string, string) (string, string, error) { return "", "", err }, nil
	}
	return func(ctx context.Context, tx *sql.Tx, hostID, hostName string) (string, string, error) {
		in := *l.New
		if strings.TrimSpace(in.Name) == "" {
			in.Name, in.FreeName = autoName(in.Username, hostName), true
		}
		p, err := s.Creds.CreateProfileTx(ctx, tx, actorID, workspaceID, in, map[string]any{"for_host": hostID})
		if err != nil {
			if r := credential.Refusal(err); r != nil {
				return "", "", &inventory.LoginError{Err: r}
			}
			return "", "", err
		}
		*made = append(*made, p.ID)
		return p.ID, p.Username, nil
	}, nil
}

func (s *Service) prepare(p *credential.NewProfile) error {
	if p.Generate != "" {
		s.generate.Lock()
		defer s.generate.Unlock()
	}
	return p.Prepare()
}

// autoName is "user on host", cut to the longest profile name.
func autoName(username, host string) string {
	name := host
	if username != "" {
		name = username + " on " + host
	}
	if len(name) > maxNameBytes {
		name = name[:maxNameBytes]
		for !utf8.ValidString(name) {
			name = name[:len(name)-1]
		}
	}
	return strings.TrimSpace(name)
}

// Typed is a login a user typed to try it.
type Typed struct {
	Kind       credential.Kind
	SecretType credential.SecretType
	Username   string
	Secret     []byte
	// Passphrase opens a key file that has one.
	Passphrase []byte
	// Unverified allows a VNC password on a path that does not prove who
	// the server is.
	Unverified bool
}

// String keeps the secret out of a stray format verb (T10).
func (t Typed) String() string { return "login.Typed{Kind:" + string(t.Kind) + " Secret:[REDACTED]}" }

// GoString implements fmt.GoStringer for %#v.
func (t Typed) GoString() string { return t.String() }

// LogValue implements slog.LogValuer.
func (t Typed) LogValue() slog.Value { return slog.StringValue(t.String()) }

// ErrNoTester means that a login of this kind cannot be tried here.
var ErrNoTester = errors.New("a login of this kind cannot be tested")

// Test tries t on an endpoint once and saves nothing (T157). The services
// check the rights, the pinned identity and the limits, and audit it.
func (s *Service) Test(ctx context.Context, actorID, workspaceID, hostID, endpointID string, t Typed) error {
	c, err := credential.TypedLogin(t.Kind, t.SecretType, t.Username, t.Secret, t.Passphrase)
	if err != nil {
		return err
	}
	defer c.Clear()
	switch {
	case t.Kind == credential.KindSSH && s.SSH != nil:
		return s.SSH.TestLogin(ctx, actorID, workspaceID, hostID, endpointID, c)
	case t.Kind == credential.KindBMC && s.BMC != nil:
		return s.BMC.TestLogin(ctx, actorID, workspaceID, hostID, endpointID, c)
	case t.Kind == credential.KindVNC && s.VNC != nil:
		return s.VNC.TestLogin(ctx, actorID, workspaceID, hostID, endpointID, c.Secret, t.Unverified, vncTimeout)
	}
	return fmt.Errorf("%w: %s", ErrNoTester, t.Kind)
}

// PlanKeyInstall says which login user of a host would get a key (R0.14). The
// SSH service checks every right.
func (s *Service) PlanKeyInstall(ctx context.Context, actorID, workspaceID, hostID, endpointID string) (sshx.KeyPlan, error) {
	if s.Keys == nil {
		return sshx.KeyPlan{}, ErrNoTester
	}
	return s.Keys.PlanKeyInstall(ctx, actorID, workspaceID, hostID, endpointID)
}

// InstallKey installs the public key of a stored profile and tries it. The
// host's login stays as it is; Set changes it when the user asks for it.
func (s *Service) InstallKey(ctx context.Context, actorID, workspaceID, hostID, endpointID string, in sshx.KeyInstall) (sshx.KeyInstalled, error) {
	if s.Keys == nil {
		return sshx.KeyInstalled{}, ErrNoTester
	}
	return s.Keys.InstallKey(ctx, actorID, workspaceID, hostID, endpointID, in)
}
