package credential

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"slices"
	"time"

	"github.com/lumarack/lumarack/internal/core/org"
	"github.com/lumarack/lumarack/internal/core/rbac"
	"github.com/lumarack/lumarack/internal/id"
)

// Profile is a credential profile without its secret. CreatedAt and
// RotatedAt are those of its secret; RotatedAt is nil until the secret is
// first replaced.
type Profile struct {
	ID          string
	WorkspaceID string
	Name        string
	Kind        Kind
	SecretType  SecretType
	Username    string
	// Comment is written after the public key of a private key profile.
	Comment   string
	CreatedAt time.Time
	RotatedAt *time.Time
	// KeyLocked: the key is stored locked with its own passphrase, which is
	// asked for once in a session (T221).
	KeyLocked bool
	// KeyUnproven: it was stored without its passphrase and never opened, so
	// its public half is only what the file says (T221).
	KeyUnproven bool
	// Revision counts the changes of the user name or secret.
	Revision int
	// Previous is the login before the last change while it can still be
	// restored, without its secret.
	Previous *Previous
	// LastUsedAt is when the profile last authenticated a connection, or
	// nil if it never did.
	LastUsedAt *time.Time
}

// NewProfile describes a profile to create. Secret stays owned by the
// caller, who should clear it after the call. It formats, logs and
// marshals with the secret redacted (T10).
type NewProfile struct {
	Name       string
	Kind       Kind
	SecretType SecretType
	Username   string
	Secret     []byte
	// Generate, if set, has the service make the private key: one of the
	// Generate constants, with no Secret.
	Generate string
	// Comment is the key's comment, for private key profiles.
	Comment string
	// Passphrase opens a key file that has one. KeepLocked stores the file as
	// it is, instead of leaving its protection to the vault.
	Passphrase []byte
	KeepLocked bool
	// FreeName takes the next free copy name when the name is taken.
	FreeName bool

	// generated is the key Prepare made. checked is the form to store of a key
	// that Prepare opened, or checkErr why it could not.
	generated []byte
	checked   []byte
	checkErr  error
}

// Prepare makes the key that Generate asks for, or opens the key file, before
// any transaction, so that the database is not locked while that computes.
// Clear removes the result. A file that cannot be opened is refused when the
// profile is created.
func (p *NewProfile) Prepare() error {
	if p.Generate == "" && p.SecretType == SecretPrivateKey && p.checked == nil && p.checkErr == nil {
		p.checked, p.checkErr = checkKey(p.Secret, p.Passphrase, p.KeepLocked)
		return nil
	}
	if p.Generate == "" || p.generated != nil {
		return nil
	}
	if p.Kind != KindSSH || p.SecretType != SecretPrivateKey || len(p.Secret) != 0 {
		return ErrInvalidGenerate
	}
	var err error
	p.generated, err = generateKey(p.Generate)
	return err
}

// Clear overwrites the secret and the generated key.
func (p *NewProfile) Clear() {
	clear(p.Secret)
	clear(p.Passphrase)
	clear(p.generated)
	clear(p.checked)
}

// checkKey returns the form of a key file to store.
func checkKey(file, passphrase []byte, keepLocked bool) ([]byte, error) {
	if keepLocked {
		return lockedPrivateKey(file, passphrase)
	}
	return canonicalPrivateKey(file, passphrase)
}

func (p NewProfile) String() string {
	return fmt.Sprintf("credential.NewProfile{Name:%q Kind:%s SecretType:%s Username:%q Secret:%s}",
		p.Name, p.Kind, p.SecretType, p.Username, redacted(p.Secret))
}

// GoString implements fmt.GoStringer for %#v.
func (p NewProfile) GoString() string { return p.String() }

// Format writes the redacted form for every verb.
func (p NewProfile) Format(f fmt.State, _ rune) { _, _ = io.WriteString(f, p.String()) }

// LogValue implements slog.LogValuer.
func (p NewProfile) LogValue() slog.Value {
	return slog.GroupValue(slog.String("name", p.Name), slog.String("kind", string(p.Kind)),
		slog.String("secret", redacted(p.Secret)))
}

// MarshalJSON encodes the redacted form.
func (p NewProfile) MarshalJSON() ([]byte, error) { return json.Marshal(p.String()) }

// ProfileUpdate holds the fields to change: nil leaves a field as it is.
// Kind and secret type are fixed after create. Secret stays owned by the
// caller and is redacted like NewProfile's.
type ProfileUpdate struct {
	Name     *string
	Username *string
	Secret   []byte
	Comment  *string
	// Passphrase and KeepLocked are NewProfile's, for a new key.
	Passphrase []byte
	KeepLocked bool
	// Revision, if set, is the profile's revision the change was made for:
	// any other refuses it (ErrChanged).
	Revision *int
}

func (u ProfileUpdate) String() string {
	name, user := "<nil>", "<nil>"
	if u.Name != nil {
		name = fmt.Sprintf("%q", *u.Name)
	}
	if u.Username != nil {
		user = fmt.Sprintf("%q", *u.Username)
	}
	secret := "<nil>"
	if u.Secret != nil {
		secret = redacted(u.Secret)
	}
	return "credential.ProfileUpdate{Name:" + name + " Username:" + user + " Secret:" + secret + "}"
}

// GoString implements fmt.GoStringer for %#v.
func (u ProfileUpdate) GoString() string { return u.String() }

// Format writes the redacted form for every verb.
func (u ProfileUpdate) Format(f fmt.State, _ rune) { _, _ = io.WriteString(f, u.String()) }

// LogValue implements slog.LogValuer.
func (u ProfileUpdate) LogValue() slog.Value { return slog.StringValue(u.String()) }

// MarshalJSON encodes the redacted form.
func (u ProfileUpdate) MarshalJSON() ([]byte, error) { return json.Marshal(u.String()) }

func redacted(b []byte) string {
	if len(b) == 0 {
		return "[EMPTY]"
	}
	return "[REDACTED]"
}

// Audit actions for credential profiles.
const (
	ActionCreate = "credential.create"
	ActionUpdate = "credential.update"
	ActionDelete = "credential.delete"
)

func target(profileID string) string { return "credential:" + auditID(profileID) }

// CreateProfile creates a profile and encrypts its secret, in one
// transaction with its audit event. Names are unique in the workspace,
// ignoring ASCII case. The event records name, kind, secret type and
// username, never the secret.
func (s *Service) CreateProfile(ctx context.Context, actorID, workspaceID string, in NewProfile) (Profile, error) {
	p := Profile{ID: id.New(), WorkspaceID: workspaceID, Kind: in.Kind, SecretType: in.SecretType}
	ev := newEvent(ActionCreate, actorID, workspaceID, target(p.ID))
	genErr := in.Prepare()
	defer func() { clear(in.generated); clear(in.checked) }()
	err := s.write(ctx, &ev, func(tx *sql.Tx) error {
		return s.createProfile(ctx, tx, &p, in, genErr, ev.Details)
	})
	if err != nil {
		return Profile{}, err
	}
	return p, nil
}

// CreateProfileTx is CreateProfile inside tx, for a login entered with its
// host (R0.13, T154): it checks manage_credentials itself, and appends its
// event in tx with details added. The caller called Prepare. A refusal is
// returned, not audited.
func (s *Service) CreateProfileTx(ctx context.Context, tx *sql.Tx, actorID, workspaceID string, in NewProfile,
	details map[string]any) (Profile, error) {
	if err := s.authorize(ctx, actorID, rbac.PermManageCredentials, workspaceID); err != nil {
		return Profile{}, err
	}
	p := Profile{ID: id.New(), WorkspaceID: workspaceID, Kind: in.Kind, SecretType: in.SecretType}
	ev := newEvent(ActionCreate, actorID, workspaceID, target(p.ID))
	maps.Copy(ev.Details, details)
	var genErr error
	if in.Generate != "" && in.generated == nil {
		genErr = ErrInvalidGenerate
	}
	if err := s.createProfile(ctx, tx, &p, in, genErr, ev.Details); err != nil {
		return Profile{}, err
	}
	if err := s.audit.AppendTx(ctx, tx, ev); err != nil {
		return Profile{}, err
	}
	return p, nil
}

// createProfile checks in and inserts it as p, recording it in details.
func (s *Service) createProfile(ctx context.Context, tx *sql.Tx, p *Profile, in NewProfile, genErr error,
	details map[string]any) error {
	workspaceID := p.WorkspaceID
	var err error
	if p.Name, err = cleanName(in.Name); err != nil {
		return err
	}
	details["name"] = p.Name
	if !validKind(in.Kind, in.SecretType) {
		return ErrInvalidKind
	}
	details["kind"], details["secret_type"] = string(p.Kind), string(p.SecretType)
	if !validUsername(in.Kind, in.Username) {
		return ErrInvalidUsername
	}
	p.Username = in.Username
	details["username"] = p.Username
	if !validComment(in.Comment) || (in.Comment != "" && in.SecretType != SecretPrivateKey) {
		return ErrInvalidComment
	}
	p.Comment = in.Comment
	var secret []byte
	if in.Generate != "" {
		if genErr != nil {
			return genErr
		}
		secret, details["generated"] = in.generated, in.Generate
	} else if in.SecretType == SecretPrivateKey {
		if secret, err = in.checked, in.checkErr; err == nil && secret == nil {
			err = ErrInvalidPrivateKey // not prepared
		}
		if err != nil {
			return err
		}
		p.KeyLocked, p.KeyUnproven = in.KeepLocked, in.KeepLocked && len(in.Passphrase) == 0
		details["key_locked"] = p.KeyLocked
		if p.KeyUnproven {
			details["key_unproven"] = true
		}
	} else if secret, err = checkSecret(in.SecretType, in.Secret, nil); err != nil {
		return err
	}
	if in.KeepLocked && !p.KeyLocked {
		return ErrKeyNotLocked // a password, or a key made here
	}
	if err := workspaceExists(ctx, tx, workspaceID); err != nil {
		return err
	}
	var count int
	if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM credential_profiles WHERE workspace_id = ?`,
		workspaceID).Scan(&count); err != nil {
		return fmt.Errorf("counting profiles: %w", err)
	}
	if count >= MaxProfiles {
		return ErrTooMany
	}
	err = nameFree(ctx, tx, workspaceID, p.ID, p.Name)
	if errors.Is(err, ErrNameTaken) && in.FreeName {
		p.Name, err = org.CopyName(p.Name, func(n string) (bool, error) {
			err := nameFree(ctx, tx, workspaceID, p.ID, n)
			if errors.Is(err, ErrNameTaken) {
				return true, nil
			}
			return false, err
		})
		details["name"] = p.Name
	}
	if err != nil {
		return err
	}
	secretID, err := s.vault.PutBoundSecretTx(ctx, tx, binding(workspaceID, p.ID, p.Kind, p.SecretType), secret)
	if err != nil {
		return fmt.Errorf("storing secret: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO credential_profiles
		(id, workspace_id, name, kind, secret_type, username, secret_ref, key_comment, key_locked, key_unproven)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		p.ID, workspaceID, p.Name, string(p.Kind), string(p.SecretType), p.Username, secretID, p.Comment, p.KeyLocked, p.KeyUnproven); err != nil {
		return fmt.Errorf("creating profile: %w", err)
	}
	*p, err = profile(ctx, tx, workspaceID, p.ID)
	return err
}

// UpdateProfile renames a profile, changes its username, or replaces its
// secret (re-encrypted with a new nonce). The event lists the changed
// fields; it has the new name and username, never the secret.
func (s *Service) UpdateProfile(ctx context.Context, actorID, workspaceID, profileID string, u ProfileUpdate) (Profile, error) {
	var p Profile
	ev := newEvent(ActionUpdate, actorID, workspaceID, target(profileID))
	// Opened before the transaction, as in Prepare.
	var key []byte
	var keyErr error
	if u.Secret != nil {
		if p, err := profile(ctx, s.db, workspaceID, profileID); err == nil && p.SecretType == SecretPrivateKey {
			key, keyErr = checkKey(u.Secret, u.Passphrase, u.KeepLocked)
			defer clear(key)
		}
	}
	err := s.write(ctx, &ev, func(tx *sql.Tx) error {
		cur, secretRef, err := profileRow(ctx, tx, workspaceID, profileID)
		if err != nil {
			return err
		}
		ev.Details["name"], ev.Details["kind"], ev.Details["secret_type"] = cur.Name, string(cur.Kind), string(cur.SecretType)
		if u.Revision != nil && *u.Revision != cur.Revision {
			return ErrChanged
		}
		oldUsername := cur.Username
		changed := []string{}
		if u.Name != nil {
			name, err := cleanName(*u.Name)
			if err != nil {
				return err
			}
			if name != cur.Name {
				if err := nameFree(ctx, tx, workspaceID, cur.ID, name); err != nil {
					return err
				}
				changed = append(changed, "name")
				ev.Details["old_name"], ev.Details["name"] = cur.Name, name
				cur.Name = name
			}
		}
		if u.Username != nil {
			if !validUsername(cur.Kind, *u.Username) {
				return ErrInvalidUsername
			}
			if *u.Username != cur.Username {
				changed = append(changed, "username")
				ev.Details["old_username"] = cur.Username
				cur.Username = *u.Username
			}
		}
		ev.Details["username"] = cur.Username
		if u.Comment != nil {
			if !validComment(*u.Comment) || (*u.Comment != "" && cur.SecretType != SecretPrivateKey) {
				return ErrInvalidComment
			}
			if *u.Comment != cur.Comment {
				changed = append(changed, "comment")
				cur.Comment = *u.Comment
			}
		}
		// The old login stays restorable for a while (T160).
		if u.Secret != nil || cur.Username != oldUsername {
			kept := true
			if !cur.unproven() {
				if kept, err = s.keepPrevious(ctx, tx, cur, secretRef, oldUsername, false); err != nil {
					return err
				}
			}
			// Of an unproven one it is not known: its first opening does this.
			if kept && u.KeepLocked && len(u.Passphrase) > 0 && keyErr == nil && cur.SecretType == SecretPrivateKey {
				// The same key without its passphrase would stay beside it.
				dropped, err := s.dropUnlockedCopy(ctx, tx, cur, key)
				if err != nil {
					return err
				}
				kept = !dropped
			}
			ev.Details["previous_kept"] = kept
		}
		if u.Secret != nil {
			secret := key
			if cur.SecretType == SecretPrivateKey {
				if keyErr != nil {
					return keyErr
				}
				cur.KeyLocked, cur.KeyUnproven = u.KeepLocked, u.KeepLocked && len(u.Passphrase) == 0
				ev.Details["key_locked"] = cur.KeyLocked
				if cur.KeyUnproven {
					ev.Details["key_unproven"] = true
				}
			} else if secret, err = checkSecret(cur.SecretType, u.Secret, nil); err != nil {
				return err
			}
			bind := binding(workspaceID, cur.ID, cur.Kind, cur.SecretType)
			if secretRef.Valid {
				// Also binds a secret written before T2.3b.
				err = s.vault.ReplaceBoundSecretTx(ctx, tx, secretRef.String, bind, secret)
			} else {
				// A profile written without a secret gets one now.
				secretRef.String, err = s.vault.PutBoundSecretTx(ctx, tx, bind, secret)
				secretRef.Valid = err == nil
			}
			if err != nil {
				return fmt.Errorf("storing secret: %w", err)
			}
			changed = append(changed, "secret")
		}
		ev.Details["changed"] = changed
		if slices.Contains(changed, "username") || slices.Contains(changed, "secret") {
			cur.Revision++
			if ev.Details["used_by_folders"], ev.Details["used_by_hosts"], err = references(ctx, tx, workspaceID, cur.ID); err != nil {
				return err
			}
		}
		if _, err := tx.ExecContext(ctx, `UPDATE credential_profiles SET name = ?, username = ?, secret_ref = ?, key_comment = ?,
			revision = ?, key_locked = ?, key_unproven = ? WHERE workspace_id = ? AND id = ?`, cur.Name, cur.Username, secretRef, cur.Comment, cur.Revision, cur.KeyLocked, cur.KeyUnproven,
			workspaceID, cur.ID); err != nil {
			return fmt.Errorf("updating profile: %w", err)
		}
		p, err = profile(ctx, tx, workspaceID, cur.ID)
		return err
	})
	if err != nil {
		return Profile{}, err
	}
	return p, nil
}

// DeleteProfile deletes a profile and its secret. A profile that folder
// settings or host overrides name is refused (ErrInUse) until they change,
// so that no host silently loses its credential.
func (s *Service) DeleteProfile(ctx context.Context, actorID, workspaceID, profileID string) error {
	ev := newEvent(ActionDelete, actorID, workspaceID, target(profileID))
	return s.write(ctx, &ev, func(tx *sql.Tx) error {
		p, secretRef, err := profileRow(ctx, tx, workspaceID, profileID)
		if err != nil {
			return err
		}
		ev.Details["name"], ev.Details["kind"] = p.Name, string(p.Kind)
		ev.Details["secret_type"], ev.Details["username"] = string(p.SecretType), p.Username
		folders, hosts, err := references(ctx, tx, workspaceID, p.ID)
		if err != nil {
			return err
		}
		if folders > 0 || hosts > 0 {
			ev.Details["used_by_folders"], ev.Details["used_by_hosts"] = folders, hosts
			return ErrInUse
		}
		if err := s.dropPrevious(ctx, tx, workspaceID, p.ID); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM credential_profiles WHERE workspace_id = ? AND id = ?`,
			workspaceID, p.ID); err != nil {
			return fmt.Errorf("deleting profile: %w", err)
		}
		if secretRef.Valid {
			if err := s.vault.DeleteSecretTx(ctx, tx, secretRef.String); err != nil {
				return fmt.Errorf("deleting secret: %w", err)
			}
		}
		return nil
	})
}

// references counts the folders whose settings and the hosts whose
// overrides name profileID, as either profile.
func references(ctx context.Context, q queryRower, workspaceID, profileID string) (folders, hosts int, err error) {
	err = q.QueryRowContext(ctx, `SELECT
		(SELECT count(*) FROM folders WHERE workspace_id = ?1 AND
			(json_extract(settings, '$.ssh_credential_profile') = ?2 OR json_extract(settings, '$.bmc_credential_profile') = ?2)),
		(SELECT count(*) FROM hosts WHERE workspace_id = ?1 AND
			(json_extract(setting_overrides, '$.ssh_credential_profile') = ?2 OR json_extract(setting_overrides, '$.bmc_credential_profile') = ?2 OR
			id IN (SELECT host_id FROM remote_endpoints WHERE workspace_id = ?1 AND credential_profile = ?2)))`,
		workspaceID, profileID).Scan(&folders, &hosts)
	if err != nil {
		return 0, 0, fmt.Errorf("checking profile references: %w", err)
	}
	return folders, hosts, nil
}

// Profile returns one profile of the workspace.
func (s *Service) Profile(ctx context.Context, workspaceID, profileID string) (Profile, error) {
	return profile(ctx, s.db, workspaceID, profileID)
}

// Profiles returns the workspace's profiles by name, ignoring ASCII case.
func (s *Service) Profiles(ctx context.Context, workspaceID string) ([]Profile, error) {
	rows, err := s.db.QueryContext(ctx, profileSelect+` WHERE p.workspace_id = ?
		ORDER BY p.name COLLATE NOCASE, p.id`, workspaceID)
	if err != nil {
		return nil, fmt.Errorf("listing profiles: %w", err)
	}
	defer func() { _ = rows.Close() }()
	out := []Profile{}
	for rows.Next() {
		p, _, err := scanProfile(rows, workspaceID)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("listing profiles: %w", err)
	}
	return out, nil
}

type queryRower interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

// profileSelect reads a profile with its secret's dates. The secrets row
// is joined for created_at and rotated_at only; ciphertext and nonce stay
// with the vault.
const profileSelect = `SELECT p.id, p.name, p.kind, p.secret_type, p.username, p.secret_ref,
	coalesce(s.created_at, ''), s.rotated_at, p.last_used_at, p.key_comment, p.revision, p.key_locked, p.key_unproven,
	o.username, o.replaced_at, o.expires_at, coalesce(o.restored, 0)
	FROM credential_profiles p LEFT JOIN secrets s ON s.id = p.secret_ref
	LEFT JOIN credential_previous o ON o.profile_id = p.id AND o.workspace_id = p.workspace_id
		AND o.expires_at > unixepoch()`

type scanner interface{ Scan(dest ...any) error }

func scanProfile(row scanner, workspaceID string) (Profile, sql.NullString, error) {
	p := Profile{WorkspaceID: workspaceID}
	var (
		kind, secretType, created string
		secretRef, rotated, used  sql.NullString
		oldUser                   sql.NullString
		replaced, expires         sql.NullInt64
		restored                  bool
	)
	if err := row.Scan(&p.ID, &p.Name, &kind, &secretType, &p.Username, &secretRef, &created, &rotated,
		&used, &p.Comment, &p.Revision, &p.KeyLocked, &p.KeyUnproven, &oldUser, &replaced, &expires, &restored); err != nil {
		return Profile{}, sql.NullString{}, err
	}
	p.Kind, p.SecretType = Kind(kind), SecretType(secretType)
	if expires.Valid {
		p.Previous = &Previous{Username: oldUser.String, ReplacedAt: time.Unix(replaced.Int64, 0).UTC(),
			ExpiresAt: time.Unix(expires.Int64, 0).UTC(), restored: restored}
	}
	if created != "" {
		t, err := time.Parse(time.RFC3339Nano, created)
		if err != nil {
			return Profile{}, sql.NullString{}, fmt.Errorf("reading profile: %w", err)
		}
		p.CreatedAt = t
	}
	if rotated.Valid {
		t, err := time.Parse(time.RFC3339Nano, rotated.String)
		if err != nil {
			return Profile{}, sql.NullString{}, fmt.Errorf("reading profile: %w", err)
		}
		p.RotatedAt = &t
	}
	if used.Valid {
		t, err := time.Parse(time.RFC3339Nano, used.String)
		if err != nil {
			return Profile{}, sql.NullString{}, fmt.Errorf("reading profile: %w", err)
		}
		p.LastUsedAt = &t
	}
	return p, secretRef, nil
}

func profileRow(ctx context.Context, q queryRower, workspaceID, profileID string) (Profile, sql.NullString, error) {
	p, ref, err := scanProfile(q.QueryRowContext(ctx, profileSelect+` WHERE p.workspace_id = ? AND p.id = ?`,
		workspaceID, profileID), workspaceID)
	if errors.Is(err, sql.ErrNoRows) {
		return Profile{}, sql.NullString{}, ErrNotFound
	}
	if err != nil {
		return Profile{}, sql.NullString{}, fmt.Errorf("reading profile: %w", err)
	}
	return p, ref, nil
}

func profile(ctx context.Context, q queryRower, workspaceID, profileID string) (Profile, error) {
	p, _, err := profileRow(ctx, q, workspaceID, profileID)
	return p, err
}

func workspaceExists(ctx context.Context, q queryRower, workspaceID string) error {
	var ok bool
	if err := q.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM workspaces WHERE id = ?)`,
		workspaceID).Scan(&ok); err != nil {
		return fmt.Errorf("reading workspace: %w", err)
	}
	if !ok {
		return ErrNotFound
	}
	return nil
}

func nameFree(ctx context.Context, q queryRower, workspaceID, profileID, name string) error {
	var taken bool
	if err := q.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM credential_profiles
		WHERE workspace_id = ? AND name = ? COLLATE NOCASE AND id <> ?)`,
		workspaceID, name, profileID).Scan(&taken); err != nil {
		return fmt.Errorf("checking profile name: %w", err)
	}
	if taken {
		return ErrNameTaken
	}
	return nil
}
