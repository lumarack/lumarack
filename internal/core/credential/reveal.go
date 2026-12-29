package credential

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"

	"github.com/lumarack/lumarack/internal/core/rbac"
	"github.com/lumarack/lumarack/internal/core/vault"
)

// ActionReveal is the audit action for showing a profile's secret.
const ActionReveal = "credential.reveal"

// Confirmation is how a user proved again who they are before a reveal.
type Confirmation string

// Confirmations. ConfirmedEarlier is one of the others, a few minutes ago in
// the same session.
const (
	ConfirmedPassphrase   Confirmation = "passphrase"
	ConfirmedPassword     Confirmation = "password"
	ConfirmedSecondFactor Confirmation = "password_and_code"
	ConfirmedProvider     Confirmation = "sign_in_provider"
	ConfirmedEarlier      Confirmation = "earlier"
)

// ErrUnconfirmed means the user may see the secret but has not proved again
// who they are.
var ErrUnconfirmed = errors.New("the reveal needs a fresh confirmation")

// Reveal returns a profile's secret to a workspace admin. It checks
// view_credentials through rbac.Authorize itself, whatever the caller
// checked, and writes credential.reveal on success and on every failure
// (denied, sealed, not found), never with the secret. The success event
// commits in the transaction that reads the secret, and the secret is
// returned only after that commit. The caller clears the returned slice.
//
// confirmedBy is how the user just proved again who they are (T189), for the
// event. With none, a user who may see the secret gets ErrUnconfirmed: the
// question, not a refusal, so it is no event. Everyone else is refused and
// audited as ever.
func (s *Service) Reveal(ctx context.Context, actorID, workspaceID, profileID string, confirmedBy Confirmation) ([]byte, error) {
	if confirmedBy == "" && s.authorize(ctx, actorID, rbac.PermViewCredentials, workspaceID) == nil {
		return nil, ErrUnconfirmed
	}
	var secret []byte
	ev := newEvent(ActionReveal, actorID, workspaceID, target(profileID))
	err := s.write(ctx, &ev, func(tx *sql.Tx) error {
		if err := s.authorize(ctx, actorID, rbac.PermViewCredentials, workspaceID); err != nil {
			return err
		}
		if confirmedBy == "" { // allowed only since the check above
			return ErrUnconfirmed
		}
		ev.Details["confirmed_by"] = string(confirmedBy)
		p, secretRef, err := profileRow(ctx, tx, workspaceID, profileID)
		if err != nil {
			return err
		}
		ev.Details["name"], ev.Details["kind"] = p.Name, string(p.Kind)
		ev.Details["secret_type"], ev.Details["username"] = string(p.SecretType), p.Username
		secret, err = s.open(ctx, tx, p, secretRef)
		return err
	})
	if err != nil {
		clear(secret)
		return nil, err
	}
	return secret, nil
}

// Credential is a profile's username and secret, for sending to a device.
// It formats, logs and marshals with the secret redacted (T10); the holder
// calls Clear when done.
type Credential struct {
	ProfileID  string
	Username   string
	SecretType SecretType
	Secret     []byte
	// Second is the password that a server wants after the key, where it was
	// typed together with it.
	Second []byte
	// Revision is the profile's when the secret was read (MarkUsed).
	Revision int
}

// Clear overwrites the secret.
func (c *Credential) Clear() {
	clear(c.Secret)
	clear(c.Second)
}

func (c Credential) String() string {
	return fmt.Sprintf("credential.Credential{ProfileID:%s Username:%q SecretType:%s Secret:%s}",
		c.ProfileID, c.Username, c.SecretType, redacted(c.Secret))
}

// GoString implements fmt.GoStringer for %#v.
func (c Credential) GoString() string { return c.String() }

// Format writes the redacted form for every verb.
func (c Credential) Format(f fmt.State, _ rune) { _, _ = io.WriteString(f, c.String()) }

// LogValue implements slog.LogValuer.
func (c Credential) LogValue() slog.Value {
	return slog.GroupValue(slog.String("profile_id", c.ProfileID), slog.String("username", c.Username),
		slog.String("secret", redacted(c.Secret)))
}

// MarshalJSON encodes the redacted form.
func (c Credential) MarshalJSON() ([]byte, error) { return json.Marshal(c.String()) }

// Use returns a profile's credential for a connection that actorID makes
// (T3.1, T4.1). It checks connect through rbac.Authorize and that the
// profile is of kind k. It writes no audit event: the connection's event
// records the profile. It never reaches an HTTP response.
func (s *Service) Use(ctx context.Context, actorID, workspaceID, profileID string, k Kind, to Address) (Credential, error) {
	if err := s.authorize(ctx, actorID, rbac.PermConnect, workspaceID); err != nil {
		return Credential{}, err
	}
	p, secretRef, err := profileRow(ctx, s.db, workspaceID, profileID)
	if err != nil {
		return Credential{}, err
	}
	if p.Kind != k {
		return Credential{}, ErrWrongKind
	}
	if err := s.checkAddress(ctx, p, to); err != nil {
		return Credential{}, err
	}
	secret, err := s.open(ctx, s.db, p, secretRef)
	if err != nil {
		return Credential{}, err
	}
	return Credential{ProfileID: p.ID, Username: p.Username, SecretType: p.SecretType, Secret: secret, Revision: p.Revision}, nil
}

// UseForHost is Use for a connection actorID makes to hostID (T10.1b2): it
// checks connect on that host through rbac.CheckHost, so a folder-scoped
// member with connect there may use the credentials of the host's chain.
// hostID is the host the user connects to, not the host the profile is
// resolved for: a jump host in front of it is transit (T10.1 Decision 5),
// and its credential is used for the target's connection. The caller
// passes only profiles that hostID or its jump chain resolves, never one a
// request named, except sshx.InstallKey, which asks for manage_credentials
// first (R0.14): its holders could assign the profile to the host. to is where
// the secret goes; a password is refused with ErrNewAddress where nobody
// confirmed that (T211). A host outside a scoped member's grants refuses with
// rbac.ErrNotVisible, as a missing one does.
func (s *Service) UseForHost(ctx context.Context, actorID, workspaceID, hostID, profileID string, k Kind, to Address) (Credential, error) {
	err := rbac.CheckHost(ctx, s.authz, actorID, rbac.PermConnect, workspaceID, hostID)
	if err != nil && !errors.Is(err, rbac.ErrForbidden) && !errors.Is(err, rbac.ErrNotMember) {
		return Credential{}, fmt.Errorf("authorizing: %w", err)
	}
	if err != nil {
		return Credential{}, err
	}
	p, secretRef, err := profileRow(ctx, s.db, workspaceID, profileID)
	if err != nil {
		return Credential{}, err
	}
	if p.Kind != k {
		return Credential{}, ErrWrongKind
	}
	if err := s.checkAddress(ctx, p, to); err != nil {
		return Credential{}, err
	}
	secret, err := s.open(ctx, s.db, p, secretRef)
	if err != nil {
		return Credential{}, err
	}
	if p.SecretType == SecretPrivateKey && isLocked(secret) {
		clear(secret)
		var ok bool
		if secret, ok = s.keys.find(ctx, actorID, p.ID, p.Revision); !ok {
			return Credential{}, ErrKeyLocked
		}
	}
	return Credential{ProfileID: p.ID, Username: p.Username, SecretType: p.SecretType, Secret: secret, Revision: p.Revision}, nil
}

// UseUnattended returns a profile's credential for a request no user
// makes: the Redfish collector's polls (T5.1, T49). It checks no
// permission, so its only caller is internal/bmc/redfish (enforced by
// TestUnattendedCallers), which passes the profile the host resolves,
// never one a request named, and sends it only over a pinned client
// (G7). It checks the workspace, the kind and the seal, and writes no
// audit event: the collector's own events record the profile.
func (s *Service) UseUnattended(ctx context.Context, workspaceID, profileID string, k Kind, to Address) (Credential, error) {
	p, secretRef, err := profileRow(ctx, s.db, workspaceID, profileID)
	if err != nil {
		return Credential{}, err
	}
	if p.Kind != k {
		return Credential{}, ErrWrongKind
	}
	if err := s.checkAddress(ctx, p, to); err != nil {
		return Credential{}, err
	}
	secret, err := s.open(ctx, s.db, p, secretRef)
	if err != nil {
		return Credential{}, err
	}
	return Credential{ProfileID: p.ID, Username: p.Username, SecretType: p.SecretType, Secret: secret, Revision: p.Revision}, nil
}

// authorize wraps a refusal so that it is audited with its constant text;
// other errors stay internal.
func (s *Service) authorize(ctx context.Context, actorID string, perm rbac.Permission, workspaceID string) error {
	err := s.authz.Authorize(ctx, actorID, perm, workspaceID)
	if err != nil && !errors.Is(err, rbac.ErrForbidden) && !errors.Is(err, rbac.ErrNotMember) {
		return fmt.Errorf("authorizing: %w", err)
	}
	return err
}

// open decrypts p's secret through q. A secret that fails its integrity
// check, including one written before secrets were bound to their profile
// (T2.3b), is ErrUnreadable; replacing it binds it.
func (s *Service) open(ctx context.Context, q vault.Querier, p Profile, secretRef sql.NullString) ([]byte, error) {
	if !secretRef.Valid {
		return nil, ErrUnreadable
	}
	secret, err := s.vault.BoundSecret(ctx, q, secretRef.String, binding(p.WorkspaceID, p.ID, p.Kind, p.SecretType))
	switch {
	case errors.Is(err, vault.ErrCorrupt), errors.Is(err, vault.ErrNotFound):
		return nil, ErrUnreadable
	case err != nil:
		return nil, fmt.Errorf("reading secret: %w", err)
	}
	return secret, nil
}
